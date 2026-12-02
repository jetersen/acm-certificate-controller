/*

acm-certificate-agent
Centre for Digital Transformation of Health
Copyright Kit Huckvale 2022.

*/

//lint:file-ignore ST1005 Override golang logging/error formatting conventions (use Validitron standard which is 'Sentence case with punctuation.')

package controllers

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	cm "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/pkg/errors"
	corev1 "k8s.io/api/core/v1"
	k8serr "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"Validitron/k8s-acm-certificate-agent/global"
)

// CertificateReconciler allows certificate-agent to be enabled by annotating the cert-manager Certificate rather than the Secret itself.
// The only responsibility of CertificateReconciler is to add/remove management annotations from the Secret.
// Annotations are then picked up by SecretReconciler which does the actual work of communicating with ACM.
type CertificateReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

func (r *CertificateReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &cm.Certificate{}, "spec.secretName", func(obj client.Object) []string {
		return []string{obj.(*cm.Certificate).Spec.SecretName}
	}); err != nil {
		return err
	}
	// Tells the controller which object type this reconciler will handle.
	return ctrl.NewControllerManagedBy(mgr).
		For(&cm.Certificate{}).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(r.certificateForSecret)).
		WithLogConstructor(buildLogConstructor(mgr, "certificate-reconciler", "cert-manager.io", "certificate")). // When multiple controllers running with a single manager, the log auto-constructor does not work. Therefore we must do manually.
		Complete(r)
}

func (r *CertificateReconciler) certificateForSecret(ctx context.Context, secret client.Object) []ctrl.Request {
	owner := secret.GetAnnotations()[global.AGENT_INHERITS_FROM_ANNOTATION]
	if owner == "" {
		return nil
	}
	var certificates cm.CertificateList
	if err := r.List(ctx, &certificates, client.InNamespace(secret.GetNamespace()), client.MatchingFields{"spec.secretName": secret.GetName()}); err != nil {
		log.FromContext(ctx).Error(err, "Find Certificate for managed Secret")
		return nil
	}
	for _, certificate := range certificates.Items {
		if string(certificate.UID) == owner {
			return []ctrl.Request{{NamespacedName: client.ObjectKeyFromObject(&certificate)}}
		}
	}
	return nil
}

func (r *CertificateReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {

	log := log.FromContext(ctx)
	finalizerID := global.DOMAIN_NAME + "/" + global.PACKAGE_NAME

	certificate := &cm.Certificate{}
	if err := r.Get(ctx, req.NamespacedName, certificate); err != nil {
		if !k8serr.IsNotFound(err) {
			log.Error(err, fmt.Sprintf("Unable to retrieve Certificate '%s'.", req.NamespacedName))
		}
		return ctrl.Result{RequeueAfter: defaultRequeueLatency}, client.IgnoreNotFound(err)
	}

	// Detect if Certificate is annotated to enable ACM certificate management.
	certificateAgentEnabledAnnotation, hasAnnotation := certificate.Annotations[global.AGENT_ENABLED_ANNOTATION]
	if !hasAnnotation {
		log.Info(fmt.Sprintf("Certificate '%s' is not annotated, stop processing.", req.NamespacedName))
		return ctrl.Result{}, nil
	}

	log.Info(fmt.Sprintf("Processing Certificate %s...", req.NamespacedName))

	// Parse the boolean value from the annotation
	certificateAgentEnabled, _ := strconv.ParseBool(certificateAgentEnabledAnnotation)

	// Certificate is marked for deletion, so clean up annotations (if they exist) on the Secret regardless of the management state.
	if !certificate.ObjectMeta.DeletionTimestamp.IsZero() {

		// Finalizer ensures object is retained until clean-up complete.
		if containsString(certificate.ObjectMeta.Finalizers, finalizerID) {

			// Secret may not yet exist, so fail silently if we can't get it.
			secret, err := r.GetSecret(certificate)
			if err == nil {

				log.Info(fmt.Sprintf("Stripping annotations from Certificate-managed Secret '%s'...", secret.Name))
				err := r.DeleteSecretManagementAnnotations(secret)
				if err != nil {
					// Log the problem but allow the certificate to be
					log.Error(err, "Unable to update Secret.")
					return ctrl.Result{}, err
				}

			}
		}

		// Remove our finalizer from the Certificate. First make sure we're using the most recent version of the Certificate object.
		if err := r.Get(ctx, req.NamespacedName, certificate); err != nil {
			if !k8serr.IsNotFound(err) {
				log.Error(err, fmt.Sprintf("Unable to retrieve Certificate '%s'.", req.NamespacedName))
			}
			return ctrl.Result{RequeueAfter: defaultRequeueLatency}, client.IgnoreNotFound(err)
		}

		certificate.ObjectMeta.Finalizers = removeString(certificate.ObjectMeta.Finalizers, finalizerID)
		if err := r.Update(ctx, certificate); err != nil {
			return ctrl.Result{RequeueAfter: defaultRequeueLatency}, errors.Wrap(err, "Could not remove finalizer from Certificate.")
		}

		log.Info("Certificate is marked for deletion: clean up complete.")
		return ctrl.Result{}, nil
	}

	// Register finalizer if it does not exist
	if !containsString(certificate.ObjectMeta.Finalizers, finalizerID) {
		certificate.ObjectMeta.Finalizers = append(certificate.ObjectMeta.Finalizers, finalizerID)
		if err := r.Update(ctx, certificate); err != nil {
			return ctrl.Result{RequeueAfter: defaultRequeueLatency}, errors.Wrap(err, "Could not add finalizer to Certificate.")
		}
	}

	// Retrieve linked Secret...
	secret, err := r.GetSecret(certificate)
	if err != nil {
		if k8serr.IsNotFound(err) {
			log.Info(fmt.Sprintf("Certificate-managed Secret '%s' not found: will retry.", certificate.Namespace+"/"+certificate.Spec.SecretName))
			return ctrl.Result{RequeueAfter: defaultRequeueLatency}, nil
		} else {
			log.Error(err, "Unable to retrieve Certificate-managed Secret.")
			return ctrl.Result{}, err
		}
	}

	// Verify that Secret can be managed...
	secretAgentEnabledAnnotation, secretAgentEnabled := secret.Annotations[global.AGENT_ENABLED_ANNOTATION]
	if secretAgentEnabled {
		secretAgentEnabled, _ = strconv.ParseBool(secretAgentEnabledAnnotation)
	}
	secretInheritsFrom, ok := secret.Annotations[global.AGENT_INHERITS_FROM_ANNOTATION]
	secretIsManagedByThisCertificate := false
	if secretAgentEnabled && (!ok || secretInheritsFrom == "") {
		log.Info(fmt.Sprintf("Secret '%s' is annotated to use certificate agent but not in managed mode: aborting.", namespacedName(secret.ObjectMeta)))
		return ctrl.Result{}, nil
	}
	if ok {
		if secretInheritsFrom == string(certificate.UID) {
			secretIsManagedByThisCertificate = true
		} else {
			log.Info(fmt.Sprintf("Secret '%s' is annotated as managed, but not by this Certificate: aborting.", namespacedName(secret.ObjectMeta)))
			return ctrl.Result{}, nil
		}
	}

	// At this point we:
	// 	 - Have a linked Secret, and
	//	 - Know that we can manage it (either because the Secret is explicitly marked as inheriting from this Certificate or it has no agent annotations)...

	// Certificate management is disabled or unspecified, so clean up annotations (if they exist) on the Secret.
	if !certificateAgentEnabled {
		log.Info(fmt.Sprintf("Certificate '%s' is not marked as managed.", req.NamespacedName))

		if secretIsManagedByThisCertificate {
			log.Info(fmt.Sprintf("Stripping annotations from Certificate-managed Secret '%s' (if present)...", namespacedName(secret.ObjectMeta)))
			err := r.DeleteSecretManagementAnnotations(secret)
			if err != nil {
				// Log the problem but allow the certificate to be
				log.Error(err, "Unable to update Secret.")
			}
		}

		return ctrl.Result{}, nil
	}

	if secretAgentEnabled && secretIsManagedByThisCertificate {
		if copyCertificateARNs(certificate.Annotations, secret.Annotations) {
			if err := r.Update(ctx, certificate); err != nil {
				return ctrl.Result{}, errors.Wrap(err, "cache ACM certificate ARNs")
			}
		}

		region := secret.Annotations[global.AGENT_CERTIFICATE_REGION_ANNOTATION]
		desiredRegion := certificate.Annotations[global.AGENT_CERTIFICATE_REGION_ANNOTATION]
		if region != desiredRegion {
			if desiredRegion == "" {
				delete(secret.Annotations, global.AGENT_CERTIFICATE_REGION_ANNOTATION)
			} else {
				secret.Annotations[global.AGENT_CERTIFICATE_REGION_ANNOTATION] = desiredRegion
			}
			return ctrl.Result{}, r.Update(ctx, secret)
		}
		return ctrl.Result{}, nil
	}

	// Otherwise... mark Secret as agent-enabled.
	log.Info(fmt.Sprintf("Adding agent annotations to Certificate-managed Secret '%s'...", namespacedName(secret.ObjectMeta)))
	annotationErr := r.AddSecretManagementAnnotations(secret, certificate)
	if annotationErr != nil {
		log.Error(annotationErr, "Unable to update Secret.")
		return ctrl.Result{RequeueAfter: defaultRequeueLatency}, annotationErr
	}

	return ctrl.Result{}, nil
}

func (r *CertificateReconciler) GetSecret(certificate *cm.Certificate) (*corev1.Secret, error) {
	secretName := certificate.Spec.SecretName
	if secretName == "" {
		return nil, fmt.Errorf("Certificate '%s' does not have a secret name defined", certificate.Namespace+"/"+certificate.Name)
	}

	secret := &corev1.Secret{}
	err := r.Get(context.TODO(), types.NamespacedName{Name: secretName, Namespace: certificate.Namespace}, secret)
	if err != nil {
		return nil, err
	}

	return secret, nil
}

func isCertificateARNAnnotation(key string) bool {
	return key == global.AGENT_CERTIFICATE_ARN_ANNOTATION || strings.HasPrefix(key, regionalARNPrefix)
}

func copyCertificateARNs(destination, source map[string]string) bool {
	changed := false
	for key, value := range source {
		if isCertificateARNAnnotation(key) && value != "" && destination[key] != value {
			destination[key] = value
			changed = true
		}
	}
	return changed
}

func (r *CertificateReconciler) DeleteSecretManagementAnnotations(secret *corev1.Secret) error {
	delete(secret.Annotations, global.AGENT_ENABLED_ANNOTATION)
	delete(secret.Annotations, global.AGENT_INHERITS_FROM_ANNOTATION)
	for key := range secret.Annotations {
		if isCertificateARNAnnotation(key) {
			delete(secret.Annotations, key)
		}
	}
	delete(secret.Annotations, global.AGENT_CERTIFICATE_EXPIRY_DATE_ANNOTATION)
	delete(secret.Annotations, global.AGENT_CERTIFICATE_SERIAL_NUMBER_ANNOTATION)
	delete(secret.Annotations, global.AGENT_CERTIFICATE_REGION_ANNOTATION)

	return r.Update(context.TODO(), secret, &client.UpdateOptions{})
}

func (r *CertificateReconciler) AddSecretManagementAnnotations(secret *corev1.Secret, certificate *cm.Certificate) error {
	if secret.Annotations == nil {
		secret.Annotations = make(map[string]string)
	}
	secret.Annotations[global.AGENT_ENABLED_ANNOTATION] = "true"
	secret.Annotations[global.AGENT_INHERITS_FROM_ANNOTATION] = string(certificate.UID)

	// Restore cached regional ARNs when cert-manager recreates the Secret.
	copyCertificateARNs(secret.Annotations, certificate.Annotations)

	// Propagate region annotation to Secret
	certificateRegions, ok := certificate.Annotations[global.AGENT_CERTIFICATE_REGION_ANNOTATION]
	if ok && certificateRegions != "" {
		secret.Annotations[global.AGENT_CERTIFICATE_REGION_ANNOTATION] = certificateRegions
	}

	return r.Update(context.TODO(), secret, &client.UpdateOptions{})
}
