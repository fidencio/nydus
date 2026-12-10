package snapshotter

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/errdefs"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/stretchr/testify/assert"
)

func TestNydusImage(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	reg := registry.Start(t)
	img := newImage(t, reg, "snapshotter/nydus-image")
	pulled := n.pull(t, img.nydus)

	manifest, err := images.Manifest(n.ctx, n.client.ContentStore(), pulled.Target(), pulled.Platform())
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	blobs := 0
	for _, layer := range manifest.Layers {
		gets := reg.Faults.Count(func(r registry.Request) bool {
			return r.Method == http.MethodGet && strings.HasSuffix(r.Path, "/blobs/"+layer.Digest.String())
		})
		_, err := n.client.ContentStore().Info(n.ctx, layer.Digest)
		if layer.Annotations[labelNydusBlob] == "true" {
			blobs++
			assert.True(t, errdefs.IsNotFound(err))
			assert.Zero(t, gets)
			continue
		}

		assert.NoError(t, err)
		assert.Positive(t, gets)
	}

	assert.Equal(t, 3, blobs)
	c := n.start(t, pulled)
	assertFiles(t, c, img)
	unit := n.unit(t, pulled)
	n.assertRunning(t, unit)
	info := n.daemonInfo(t, pulled)
	assert.NotEmpty(t, info.Version)
	assert.Positive(t, info.PID)
	assert.Contains(t, info.Capabilities, "backend_auth_basic")
	assert.Equal(t, []string{unit}, n.units(t))
}

func TestMixedImages(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	img := newImage(t, registry.Start(t), "snapshotter/mixed")
	oci := n.start(t, n.pull(t, img.oci))
	nydusImage := n.pull(t, img.nydus)
	nydus := n.start(t, nydusImage)

	assertFiles(t, oci, img)
	assertFiles(t, nydus, img)
	unit := n.unit(t, nydusImage)
	n.assertRunning(t, unit)
	assert.Equal(t, []string{unit}, n.units(t))
}

func TestUnlabelledPull(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	img := newImage(t, registry.Start(t), "snapshotter/unlabelled")
	pulled, err := n.tryPull(img.nydus)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	_, err = n.tryStart(pulled)
	assert.ErrorContains(t, err, "cri.image-ref")
	tasks, err := n.client.TaskService().List(n.ctx, nil)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	assert.Empty(t, tasks.Tasks)
	assert.Empty(t, n.units(t))
}

func TestPrefetchLabel(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	img := newImage(t, registry.Start(t), "snapshotter/prefetch")
	pulled := n.pull(t, img.nydus, withPrefetch("all"))
	c := n.start(t, pulled)

	assertFiles(t, c, img)
	assert.Equal(t, "all", n.renderedConfig(t, pulled).Prefetch.Scope)
}

func TestPrivateRegistry(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	origin := registry.Start(t)
	auth := startBasicAuth(t, origin, "nydus", "secret")
	img := newImage(t, origin, "snapshotter/private").on(auth.host)
	n.login(t, auth.host, "nydus", "secret")
	pulled := n.pull(t, img.nydus)
	c := n.start(t, pulled)

	assertFiles(t, c, img)
	assert.Positive(t, auth.challenges.Load())
	config := n.renderedConfig(t, pulled)
	assert.Equal(t, "http://"+auth.host, config.Backend.Config.Addr)
	assert.Equal(t, base64.StdEncoding.EncodeToString([]byte("nydus:secret")), config.Backend.Config.Auth)
}

func TestRegistryHosts(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	origin := registry.Start(t)
	host := "registry.nydus-e2e.test"
	img := newImage(t, origin, "snapshotter/hosts").on(host)
	n.writeHosts(t, host, fmt.Sprintf("server = %q\n", origin.URL))
	pulled := n.pull(t, img.nydus, n.withHosts())
	c := n.start(t, pulled)

	assertFiles(t, c, img)
	assert.Equal(t, origin.URL, n.renderedConfig(t, pulled).Backend.Config.Addr)
	assert.Positive(t, origin.Faults.BlobGets())
}

func TestRegistryHostsMultiCA(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	origin := registry.Start(t)
	unusedCA, _ := newTestCA(t)
	serverCA, serverCert := newTestCA(t)

	target, err := url.Parse(origin.URL)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	srv := httptest.NewUnstartedServer(httputil.NewSingleHostReverseProxy(target))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	host := "tls.nydus-e2e.test"
	hostDir := filepath.Join(n.certsDir(), host)
	unusedPath := filepath.Join(hostDir, "unused.pem")
	serverPath := filepath.Join(hostDir, "server.pem")
	copyFile(t, unusedCA, unusedPath, 0o644)
	copyFile(t, serverCA, serverPath, 0o644)
	n.writeHosts(t, host, fmt.Sprintf("server = %q\nca = [%q, %q]\n", srv.URL, "unused.pem", "server.pem"))

	img := newImage(t, origin, "snapshotter/multi-ca").on(host)
	pulled := n.pull(t, img.nydus, n.withHosts())
	c := n.start(t, pulled)

	assertFiles(t, c, img)
	cfg := n.renderedConfig(t, pulled)
	assert.Equal(t, srv.URL, cfg.Backend.Config.Addr)
	assert.Equal(t, []string{unusedPath, serverPath}, cfg.Backend.Config.HTTP.TLS.CACerts)
	assert.Positive(t, origin.Faults.BlobGets())
}

func TestOCILayerOverNydus(t *testing.T) {
	t.Parallel()
	n := newNode(t)
	reg := registry.Start(t)
	img := newImage(t, reg, "snapshotter/oci-over-nydus")

	upperDir := t.TempDir()
	overridePath := filepath.Join(upperDir, "id")
	addedPath := filepath.Join(upperDir, "overlay-added")
	if !assert.NoError(t, os.WriteFile(overridePath, []byte("overridden-by-oci\n"), 0o644)) {
		t.FailNow()
	}

	if !assert.NoError(t, os.WriteFile(addedPath, []byte("upper-oci-layer\n"), 0o644)) {
		t.FailNow()
	}

	layeredRef := reg.Ref("snapshotter/oci-over-nydus", "layered")
	appendOCILayer(t, img.nydus, layeredRef, upperDir)

	pulled := n.pull(t, layeredRef)
	c := n.start(t, pulled)

	expected := maps.Clone(img.files)
	expected["/id"] = sha256Hex(t, overridePath)
	expected["/overlay-added"] = sha256Hex(t, addedPath)
	assertFiles(t, c, image{files: expected})

	units := n.units(t)
	assert.Len(t, units, 1)
	n.assertRunning(t, units[0])
}

func appendOCILayer(t *testing.T, baseRef, targetRef, dir string) {
	t.Helper()
	layerTar := filepath.Join(t.TempDir(), "layer.tar")
	f, err := os.Create(layerTar)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	if !assert.NoError(t, fstest.WriteTar(f, dir)) {
		_ = f.Close()
		t.FailNow()
	}

	if !assert.NoError(t, f.Close()) {
		t.FailNow()
	}

	layer, err := tarball.LayerFromFile(layerTar)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	src, err := name.ParseReference(baseRef, name.Insecure)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	base, err := remote.Image(src)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	layered, err := mutate.AppendLayers(base, layer)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	dst, err := name.ParseReference(targetRef, name.Insecure)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	if !assert.NoError(t, remote.Write(dst, layered)) {
		t.FailNow()
	}
}

func newTestCA(t *testing.T) (string, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "nydus e2e CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}

	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	caPEM := filepath.Join(t.TempDir(), "ca.pem")
	if !assert.NoError(t, os.WriteFile(caPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644)) {
		t.FailNow()
	}

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	caParsed, err := x509.ParseCertificate(caDER)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caParsed, &serverKey.PublicKey, caKey)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	return caPEM, tls.Certificate{Certificate: [][]byte{serverDER}, PrivateKey: serverKey}
}

type basicAuth struct {
	host       string
	challenges atomic.Int32
	credential atomic.Value
}

func (b *basicAuth) rotate(user, password string) {
	b.credential.Store(user + ":" + password)
}

func startBasicAuth(t *testing.T, origin *registry.Registry, user, password string) *basicAuth {
	t.Helper()
	target, err := url.Parse(origin.URL)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	proxy := httputil.NewSingleHostReverseProxy(target)
	b := &basicAuth{}
	b.rotate(user, password)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u+":"+p != b.credential.Load() {
			b.challenges.Add(1)
			w.Header().Set("WWW-Authenticate", `Basic realm="e2e"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	b.host = strings.TrimPrefix(srv.URL, "http://")
	return b
}

func withPrefetch(scope string) containerd.RemoteOpt {
	return containerd.WithPullSnapshotter(plugin, snapshots.WithLabels(map[string]string{labelPrefetch: scope}))
}
