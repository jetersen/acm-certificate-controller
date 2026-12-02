package controllers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/acm/types"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"Validitron/k8s-acm-certificate-agent/global"
)

func TestMultiRegionReconcile(t *testing.T) {
	const (
		europe   = "eu-west-1"
		virginia = "us-east-1"
		euARN    = "arn:aws:acm:eu-west-1:123456789012:certificate/europe"
		usARN    = "arn:aws:acm:us-east-1:123456789012:certificate/virginia"
	)
	ctx := context.Background()
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: "test-tls", Namespace: "test",
			Annotations: map[string]string{
				global.AGENT_ENABLED_ANNOTATION:         "true",
				global.AGENT_CERTIFICATE_ARN_ANNOTATION: euARN,
			},
		},
		Type: corev1.SecretTypeTLS,
		Data: tlsMaterial(t, 2),
	}
	key := client.ObjectKeyFromObject(secret)
	kube := fake.NewClientBuilder().WithObjects(secret).Build()
	type regionalACM struct {
		arn, serial   string
		describeFails bool
		imports       []string
	}
	regional := map[string]*regionalACM{
		europe:   {arn: euARN, serial: "01"},
		virginia: {arn: usARN},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		reply := func(payload any) {
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			if err := json.NewEncoder(w).Encode(payload); err != nil {
				t.Error(err)
			}
		}
		var payload struct {
			CertificateARN string `json:"CertificateArn"`
			Certificate    []byte
			Tags           []types.Tag
		}
		if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		scope := strings.Split(req.Header.Get("Authorization"), "/")
		if len(scope) < 3 || regional[scope[2]] == nil {
			t.Errorf("unexpected signing scope: %v", scope)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		acm := regional[scope[2]]
		if payload.CertificateARN != "" && payload.CertificateARN != acm.arn {
			t.Errorf("ARN %s used in region %s", payload.CertificateARN, scope[2])
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch req.Header.Get("X-Amz-Target") {
		case "CertificateManager.DescribeCertificate":
			if acm.describeFails {
				w.WriteHeader(http.StatusBadRequest)
				reply(map[string]string{"__type": "AccessDeniedException", "message": "access denied"})
				return
			}
			reply(map[string]any{"Certificate": map[string]string{"CertificateArn": acm.arn, "Serial": acm.serial}})
		case "CertificateManager.ListCertificates":
			reply(map[string]any{"CertificateSummaryList": []any{}})
		case "CertificateManager.ImportCertificate":
			block, _ := pem.Decode(payload.Certificate)
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if payload.CertificateARN == "" && len(payload.Tags) == 0 {
				t.Error("initial import must include ownership tags")
			}
			acm.serial = cert.SerialNumber.Text(16)
			acm.imports = append(acm.imports, payload.CertificateARN)
			reply(map[string]string{"CertificateArn": acm.arn})
		case "CertificateManager.ListTagsForCertificate", "CertificateManager.AddTagsToCertificate":
			reply(map[string]any{})
		default:
			t.Errorf("unexpected ACM request %s", req.Header.Get("X-Amz-Target"))
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()

	r := &SecretReconciler{
		Client: kube,
		loadAWSConfig: func(context.Context) (aws.Config, error) {
			return aws.Config{
				Region: europe, BaseEndpoint: aws.String(server.URL),
				Credentials: credentials.NewStaticCredentialsProvider("access", "secret", ""),
			}, nil
		},
	}
	reconcile := func() error {
		_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key})
		if getErr := kube.Get(ctx, key, secret); getErr != nil {
			t.Fatal(getErr)
		}
		return err
	}
	checkAnnotation := func(key, want string) {
		t.Helper()
		if got := secret.Annotations[key]; got != want {
			t.Errorf("annotation %s = %q, want %q", key, got, want)
		}
	}

	if err := reconcile(); err != nil {
		t.Fatal(err)
	}
	checkAnnotation(global.AGENT_CERTIFICATE_ARN_ANNOTATION, euARN)
	checkAnnotation(regionalARNPrefix+europe, "")

	secret.Annotations[global.AGENT_CERTIFICATE_REGION_ANNOTATION] = "us-east-1, eu-west-1, us-east-1"
	secret.Data = tlsMaterial(t, 3)
	if err := kube.Update(ctx, secret); err != nil {
		t.Fatal(err)
	}
	regional[europe].describeFails = true
	if err := reconcile(); err == nil || !strings.Contains(err.Error(), europe) {
		t.Fatalf("expected a regional error, got %v", err)
	}
	checkAnnotation(global.AGENT_CERTIFICATE_ARN_ANNOTATION, usARN)
	checkAnnotation(regionalARNPrefix+europe, euARN)
	checkAnnotation(regionalARNPrefix+virginia, usARN)

	regional[europe].describeFails = false
	if err := reconcile(); err != nil {
		t.Fatal(err)
	}
	if len(regional[virginia].imports) != 1 {
		t.Fatalf("retry reimported successful region: %v", regional[virginia].imports)
	}

	secret.Data = tlsMaterial(t, 4)
	if err := kube.Update(ctx, secret); err != nil {
		t.Fatal(err)
	}
	if err := reconcile(); err != nil {
		t.Fatal(err)
	}
	if got := regional[europe].imports; len(got) != 3 || got[0] != euARN || got[1] != euARN || got[2] != euARN {
		t.Errorf("EU imports = %v, want three reimports into %s", got, euARN)
	}
	if got := regional[virginia].imports; len(got) != 2 || got[0] != "" || got[1] != usARN {
		t.Errorf("US imports = %v, want initial import and reimport into %s", got, usARN)
	}

	ingress := &IngressReconciler{awsRegion: europe}
	arn, err := ingress.FindCertificateArnForHost([]corev1.Secret{*secret}, "test.example.com")
	if err != nil || arn != euARN {
		t.Errorf("Ingress selected ARN %q, error %v, want %s, annotations %v", arn, err, euARN, secret.Annotations)
	}
}

func tlsMaterial(t *testing.T, serial int64) map[string][]byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "test.example.com"},
		DNSNames:     []string{"test.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{
		corev1.TLSCertKey:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}),
		corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privateKey}),
	}
}

func TestCertificateRegionsRejectsEmptyEntries(t *testing.T) {
	if _, err := certificateRegions("us-east-1,,eu-west-1", ""); err == nil {
		t.Fatal("empty list entry was accepted")
	}
}
