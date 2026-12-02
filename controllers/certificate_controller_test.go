package controllers

import (
	"context"
	"maps"
	"testing"

	cm "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"Validitron/k8s-acm-certificate-agent/global"
)

func TestCertificateRestoresRegionalARNsAfterSecretRecreation(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{cm.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	const regionList = "eu-west-1,us-east-1"
	regionalARNs := map[string]string{
		regionalARNPrefix + "eu-west-1": "arn:aws:acm:eu-west-1:123456789012:certificate/europe",
		regionalARNPrefix + "us-east-1": "arn:aws:acm:us-east-1:123456789012:certificate/virginia",
	}
	cert := &cm.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "test-cert", Namespace: "test", UID: "test-cert-uid",
			Annotations: map[string]string{
				global.AGENT_ENABLED_ANNOTATION: "true",
			},
		},
		Spec: cm.CertificateSpec{SecretName: "test-tls"},
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: cert.Spec.SecretName, Namespace: cert.Namespace,
			Annotations: map[string]string{
				global.AGENT_ENABLED_ANNOTATION:       "true",
				global.AGENT_INHERITS_FROM_ANNOTATION: string(cert.UID),
			},
		},
		Type: corev1.SecretTypeTLS,
	}
	maps.Copy(secret.Annotations, regionalARNs)
	kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cert, secret).
		WithIndex(&cm.Certificate{}, "spec.secretName", func(obj client.Object) []string {
			return []string{obj.(*cm.Certificate).Spec.SecretName}
		}).Build()
	r := &CertificateReconciler{Client: kube}
	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cert)}
	secretKey := client.ObjectKeyFromObject(secret)
	requests := r.certificateForSecret(ctx, secret)
	if len(requests) != 1 || requests[0] != req {
		t.Fatalf("managed Secret triggered %v, want %v", requests, req)
	}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}

	if err := kube.Get(ctx, req.NamespacedName, cert); err != nil {
		t.Fatal(err)
	}
	cert.Annotations[global.AGENT_CERTIFICATE_REGION_ANNOTATION] = regionList
	if err := kube.Update(ctx, cert); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(ctx, secretKey, secret); err != nil {
		t.Fatal(err)
	}
	if got := secret.Annotations[global.AGENT_CERTIFICATE_REGION_ANNOTATION]; got != regionList {
		t.Fatalf("existing Secret region = %q, want %q", got, regionList)
	}

	if err := kube.Delete(ctx, secret); err != nil {
		t.Fatal(err)
	}
	secret = &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: secretKey.Name, Namespace: secretKey.Namespace},
		Type:       corev1.SecretTypeTLS,
	}
	if err := kube.Create(ctx, secret); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	if err := kube.Get(ctx, secretKey, secret); err != nil {
		t.Fatal(err)
	}
	for key, want := range regionalARNs {
		if got := secret.Annotations[key]; got != want {
			t.Errorf("recreated Secret %s = %q, want %q", key, got, want)
		}
	}
}
