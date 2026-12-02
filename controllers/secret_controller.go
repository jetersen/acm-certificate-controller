/*

acm-certificate-agent
Centre for Digital Transformation of Health
Copyright Kit Huckvale 2022.

*/

//lint:file-ignore ST1005 Override golang logging/error formatting conventions (use Validitron standard which is 'Sentence case with punctuation.')

package controllers

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	"github.com/aws/aws-sdk-go-v2/service/acm/types"
	"github.com/google/uuid"
	corev1 "k8s.io/api/core/v1"
	k8serr "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	"Validitron/k8s-acm-certificate-agent/global"
)

// SecretReconciler uploads and synchronizes SSL certificates contained in K8S Secrets with ACM.
type SecretReconciler struct {
	client.Client
	Scheme        *runtime.Scheme
	loadAWSConfig func(context.Context) (aws.Config, error)
}

type CertificateDetails struct {
	SecretName    *string
	Namespace     *string
	Certificate   *CertificateWrapper
	Intermediates []*CertificateWrapper
	CA            *CertificateWrapper
	PrivateKey    []byte
}

type CertificateWrapper struct {
	PEM  string
	x509 *x509.Certificate
}

const regionalARNPrefix = global.AGENT_CERTIFICATE_ARN_ANNOTATION + "."

func certificateRegions(annotation, defaultRegion string) ([]string, error) {
	if strings.TrimSpace(annotation) == "" {
		return []string{defaultRegion}, nil
	}

	var regions []string
	seen := make(map[string]bool)
	for _, value := range strings.Split(annotation, ",") {
		region := strings.TrimSpace(value)
		if len(validation.IsDNS1123Label(region)) != 0 || len(validation.IsQualifiedName(regionalARNPrefix+region)) != 0 {
			return nil, fmt.Errorf("invalid ACM region %q in region annotation", value)
		}
		if !seen[region] {
			regions = append(regions, region)
			seen[region] = true
		}
	}
	return regions, nil
}

func certificateARNForRegion(annotations map[string]string, region string) string {
	for _, key := range []string{global.AGENT_CERTIFICATE_ARN_ANNOTATION, regionalARNPrefix + region} {
		value := annotations[key]
		parsed, err := arn.Parse(value)
		if err == nil && parsed.Service == "acm" && parsed.Region == region && strings.HasPrefix(parsed.Resource, "certificate/") {
			return value
		}
	}
	return ""
}

func (r *SecretReconciler) SetupWithManager(mgr ctrl.Manager) error {
	// Tells the controller which object type this reconciler will handle.
	return ctrl.NewControllerManagedBy(mgr).
		For(&corev1.Secret{}).
		WithEventFilter(predicate.NewPredicateFuncs(func(obj client.Object) bool {

			// Only handle Secrets of type 'kubernetes.io/tls'
			secret, ok := obj.(*corev1.Secret)
			if ok {
				ok = (secret.Type == corev1.SecretTypeTLS)
			}

			return ok

		})).
		WithLogConstructor(buildLogConstructor(mgr, "secret-reconciler", "(core)", "secret")). // When multiple controllers running with a single manager, the log auto-constructor does not work. Therefore we must do manually.
		Complete(r)
}

func (r *SecretReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {

	log := log.FromContext(ctx)

	secret := &corev1.Secret{}
	if err := r.Get(ctx, req.NamespacedName, secret); err != nil {
		if !k8serr.IsNotFound(err) {
			log.Error(err, "Unable to retrieve Secret.")
		}
		return ctrl.Result{RequeueAfter: defaultRequeueLatency}, client.IgnoreNotFound(err)
	}

	log.Info(fmt.Sprintf("Processing Secret %s...", req.NamespacedName))

	if secret.Type != corev1.SecretTypeTLS {
		log.Info("Secret is not a TLS certificate: aborting.")
		return ctrl.Result{}, nil
	}

	// Object is marked for deletion - nothing to do (the operator never removes synced ACM certificates.)
	if !secret.ObjectMeta.DeletionTimestamp.IsZero() {
		log.Info("Secret is marked for deletion: nothing to do.")
		return ctrl.Result{}, nil
	}

	// Detect if secret is annotated to enable ACM certificate management.
	annotationValue, agentEnabled := secret.Annotations[global.AGENT_ENABLED_ANNOTATION]
	if agentEnabled {
		agentEnabled, _ = strconv.ParseBool(annotationValue)
	}
	if !agentEnabled {
		log.Info("Secret is not annotated to use certificate agent: aborting.")
		return ctrl.Result{}, nil
		// NB that if a user manually clears the secret acm-certificate-agent annotations, but the cert-manager certificate still has an 'acm-certificate-agent/enabled' annotation, then eventually the secret will be reconfigured (via certificate_controller) as agent-managed (and decorated with the appropriate annotations.) This happens because operators periodically run even if there are no changes to the target manifests.
	}

	// Parse out leaf certificate, intermediates chain and private key from the K8s Secret.
	certificateDetails, err := r.ParseCertificateDetails(secret)
	if err != nil {
		log.Error(err, "Could not parse certificate: aborting.")
		return ctrl.Result{}, nil
	}

	// Check that certificate is in date.
	if certificateDetails.Certificate.x509.NotBefore.After(time.Now()) {
		log.Error(err, "Certificate is not yet valid: aborting.")
		return ctrl.Result{}, nil
	}
	if certificateDetails.Certificate.x509.NotAfter.Before(time.Now()) {
		log.Error(err, "Certificate has expired: aborting.")
		return ctrl.Result{}, nil
	}

	loadConfig := r.loadAWSConfig
	if loadConfig == nil {
		loadConfig = func(ctx context.Context) (aws.Config, error) { return config.LoadDefaultConfig(ctx) }
	}
	cfg, err := loadConfig(ctx)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("load AWS configuration: %w", err)
	}

	regions, err := certificateRegions(secret.Annotations[global.AGENT_CERTIFICATE_REGION_ANNOTATION], cfg.Region)
	if err != nil {
		return ctrl.Result{}, err
	}
	if regions[0] == "" {
		return ctrl.Result{}, errors.New("set an AWS region in the SDK configuration or region annotation")
	}

	before := secret.DeepCopy()
	var syncErrors []error
	for i, region := range regions {
		regionalConfig := cfg
		regionalConfig.Region = region
		acmClient := acm.NewFromConfig(regionalConfig)
		existingARN := certificateARNForRegion(before.Annotations, region)
		trackRegionalARN := len(regions) > 1 || before.Annotations[regionalARNPrefix+region] != ""
		// Preserve the legacy ARN even if its first regional reconcile fails
		// after another region has taken over the legacy annotation.
		if trackRegionalARN && existingARN != "" {
			secret.Annotations[regionalARNPrefix+region] = existingARN
		}
		certificateARN, err := r.syncCertificate(ctx, acmClient, certificateDetails, existingARN)
		if err != nil {
			syncErrors = append(syncErrors, fmt.Errorf("sync certificate in %s: %w", region, err))
			continue
		}

		// Track the regional ARN after fan-out, including when a list is reduced to one region.
		if trackRegionalARN {
			secret.Annotations[regionalARNPrefix+region] = certificateARN
		}
		if i == 0 {
			secret.Annotations[global.AGENT_CERTIFICATE_ARN_ANNOTATION] = certificateARN
			leaf := certificateDetails.Certificate.x509
			secret.Annotations[global.AGENT_CERTIFICATE_SERIAL_NUMBER_ANNOTATION] = r.FormatX509SerialNumber(leaf.SerialNumber)
			secret.Annotations[global.AGENT_CERTIFICATE_EXPIRY_DATE_ANNOTATION] = leaf.NotAfter.Format(time.RFC3339)
			secret.Annotations[global.AGENT_CERTIFICATE_DOMAIN_NAMES_ANNOTATION] = strings.Join(r.ExtractCertificateDomains(leaf), ", ")
		}
	}

	if !maps.Equal(before.Annotations, secret.Annotations) {
		patch := client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})
		if err := r.Patch(ctx, secret, patch); err != nil {
			syncErrors = append(syncErrors, fmt.Errorf("persist ACM annotations: %w", err))
		}
	}
	return ctrl.Result{}, errors.Join(syncErrors...)
}

func (r *SecretReconciler) syncCertificate(ctx context.Context, acmClient *acm.Client, details CertificateDetails, existingARN string) (string, error) {
	leaf := details.Certificate.x509
	matchesSerial := func(certificate *types.CertificateDetail) bool {
		serial, ok := new(big.Int).SetString(strings.ReplaceAll(aws.ToString(certificate.Serial), ":", ""), 16)
		return ok && leaf.SerialNumber.Cmp(serial) == 0
	}

	var certificateARN *string
	var createdAt *string
	if existingARN != "" {
		result, err := acmClient.DescribeCertificate(ctx, &acm.DescribeCertificateInput{CertificateArn: aws.String(existingARN)})
		var notFound *types.ResourceNotFoundException
		switch {
		case err == nil:
			if matchesSerial(result.Certificate) {
				return existingARN, nil
			}
			certificateARN = aws.String(existingARN)
			createdAt = r.GetACMCertificateTag(ctx, acmClient, certificateARN, "tron/createdAt")
		case !errors.As(err, &notFound):
			return "", fmt.Errorf("describe %s: %w", existingARN, err)
		}
	}

	if certificateARN == nil {
		// ACM imports have no idempotency token. Look for the current certificate
		// before creating one in case a previous import succeeded without a Secret write.
		domain := leaf.Subject.CommonName
		if domain == "" && len(leaf.DNSNames) > 0 {
			domain = leaf.DNSNames[0]
		}
		matches, err := r.FindACMCertificatesByDomain(ctx, acmClient, domain)
		if err != nil {
			return "", fmt.Errorf("find existing certificates: %w", err)
		}
		for _, match := range matches {
			if matchesSerial(match.Certificate) {
				return aws.ToString(match.Certificate.CertificateArn), nil
			}
		}
	}

	tags := r.CreateStandardTagArray(createdAt, *details.Namespace+"/"+*details.SecretName)
	input := &acm.ImportCertificateInput{
		Certificate:    []byte(details.Certificate.PEM),
		PrivateKey:     details.PrivateKey,
		CertificateArn: certificateARN,
	}
	if chain := r.CertificateWrapperArrayToPEM(details.Intermediates); chain != nil {
		input.CertificateChain = []byte(*chain)
	}
	if certificateARN == nil {
		input.Tags = tags
	}
	log.FromContext(ctx).Info("Importing certificate into ACM", "chain", r.DescribeCertificateChain(&details))
	result, err := acmClient.ImportCertificate(ctx, input)
	if err != nil {
		return "", fmt.Errorf("import certificate: %w", err)
	}
	importedARN := aws.ToString(result.CertificateArn)
	if importedARN == "" {
		return "", errors.New("ACM returned an empty certificate ARN")
	}
	if certificateARN != nil {
		// ACM accepts tags on initial import. Reimports use the tagging API.
		_, err := acmClient.AddTagsToCertificate(ctx, &acm.AddTagsToCertificateInput{
			CertificateArn: result.CertificateArn,
			Tags:           tags,
		})
		if err != nil {
			return "", fmt.Errorf("tag certificate %s: %w", importedARN, err)
		}
	}
	return importedARN, nil
}

func (r *SecretReconciler) ParseCertificateDetails(secret *corev1.Secret) (CertificateDetails, error) {

	certBytes, ok := secret.Data["tls.crt"]
	if !ok || len(certBytes) == 0 {
		return CertificateDetails{}, errors.New("'tls.crt' is missing or empty")
	}

	pkBytes, ok := secret.Data["tls.key"]
	if !ok || len(pkBytes) == 0 {
		return CertificateDetails{}, errors.New("'tls.key' is missing or empty")
	}

	// Not currently used.
	// Authority will not be submitted to ACM since roots must be distributed independently to be useful for trust (!).
	// Not all secrets are expected to have a ca.crt defined.
	/*
		caBytes, ok := secret.Data["ca.crt"]
		var ca *CertificateWrapper
		if ok && len(caBytes) > 0 {
			block, _ := pem.Decode(caBytes)
			if block == nil {
				return CertificateDetails{}, errors.New("Could not decode certificate within 'ca.crt'.")
			}
			certificate, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return CertificateDetails{}, errors.New("Could not parse certificate within 'tls.crt'.")
			}
			ca = &CertificateWrapper{
				PEM:  string(caBytes),
				x509: certificate,
			}
		}
	*/

	// Parse all certificates from the PEM data
	certificates, err := r.parseCertificatesFromPEM(certBytes)
	if err != nil {
		return CertificateDetails{}, fmt.Errorf("failed to parse certificates: %w", err)
	}

	if len(certificates) == 0 {
		return CertificateDetails{}, errors.New("no certificates found in 'tls.crt'")
	}

	// Build certificate chain: leaf certificate is first, intermediates follow
	leaf, intermediates, err := r.buildCertificateChain(certificates)
	if err != nil {
		return CertificateDetails{}, fmt.Errorf("failed to build certificate chain: %w", err)
	}

	output := &CertificateDetails{
		SecretName:    &secret.Name,
		Namespace:     &secret.Namespace,
		Certificate:   leaf,
		Intermediates: intermediates,
		CA:            nil, /*ca*/
		PrivateKey:    pkBytes,
	}

	return *output, nil
}

func (r *SecretReconciler) FindACMCertificatesByDomain(ctx context.Context, acmClient *acm.Client, domainName string) ([]*acm.DescribeCertificateOutput, error) {

	var output []*acm.DescribeCertificateOutput

	// AWS API for ACM provides no way (currently @v2.x) to search for certificates by domain, so we must iterate through.

	var nextToken string
	for {
		input := acm.ListCertificatesInput{
			MaxItems: aws.Int32(10),
			Includes: &types.Filters{KeyTypes: types.KeyAlgorithm("").Values()},
		}
		if nextToken != "" {
			input.NextToken = aws.String(nextToken)
		}

		listOutput, err := acmClient.ListCertificates(ctx, &input)
		if err != nil {
			return output, err
		}

		for _, acmCertificateSummary := range listOutput.CertificateSummaryList {
			if aws.ToString(acmCertificateSummary.DomainName) == domainName {

				// Retrieve certificate details
				describeInput := acm.DescribeCertificateInput{
					CertificateArn: acmCertificateSummary.CertificateArn,
				}
				acmCertificate, err := acmClient.DescribeCertificate(ctx, &describeInput)
				if err != nil {
					return output, err
				}

				output = append(output, acmCertificate)
			}
		}

		if listOutput.NextToken != nil {
			nextToken = *listOutput.NextToken
		} else {
			nextToken = ""
		}

		if nextToken == "" {
			break
		}
	}

	return output, nil
}

func (r *SecretReconciler) DescribeCertificateChain(certificateDetails *CertificateDetails) string {

	output := certificateDetails.Certificate.x509.Subject.CommonName

	if len(certificateDetails.Intermediates) == 0 {
		return output
	}

	for _, certificateWrapper := range certificateDetails.Intermediates {
		output += " < " + certificateWrapper.x509.Subject.CommonName
	}

	return output
}

func (r *SecretReconciler) CertificateWrapperArrayToPEM(wrapperArray []*CertificateWrapper) *string {
	var output string

	if len(wrapperArray) == 0 {
		return nil
	}

	for i, certificateWrapper := range wrapperArray {
		if i > 0 {
			output += "\n"
		}
		output += certificateWrapper.PEM
	}

	return &output
}

func (r *SecretReconciler) GetACMCertificateTag(ctx context.Context, acmClient *acm.Client, certificateArn *string, tagKey string) *string {

	input := acm.ListTagsForCertificateInput{
		CertificateArn: certificateArn,
	}
	tags, err := acmClient.ListTagsForCertificate(ctx, &input)
	if err != nil {
		return nil
	}

	for _, tag := range tags.Tags {
		if *tag.Key == tagKey {
			return tag.Value
		}
	}

	return nil
}

func (r *SecretReconciler) CreateStandardTagArray(createdAtString *string, namespaceAndResource string) []types.Tag {

	now := aws.String(time.Now().UTC().Format(global.ISO_8601_FORMAT))

	createModifiedTag := true

	if createdAtString == nil {
		createdAtString = now     // Why this weird format string? Because: reasons. (https://pkg.go.dev/time)	}
		createModifiedTag = false // No previous createdAt timestamp, therefore don't create a 'modifiedAt' tag.
	}

	output := []types.Tag{
		{
			Key:   aws.String("tron/correlationId"),
			Value: aws.String(strings.ReplaceAll(base64.StdEncoding.EncodeToString([]byte(uuid.New().String())), "=", "")),
		},
		{
			Key:   aws.String("tron/createdBy"),
			Value: aws.String(global.PACKAGE_NAME),
		},
		{
			Key:   aws.String("tron/createdAt"),
			Value: createdAtString,
		},
		{
			Key:   aws.String("tron/resourceReference"),
			Value: aws.String(namespaceAndResource),
		},
	}

	if createModifiedTag {
		output = append(output, types.Tag{
			Key:   aws.String("tron/modifiedAt"),
			Value: now,
		})
	}

	return output
}

func (r *SecretReconciler) FormatX509SerialNumber(number *big.Int) string {
	hex := number.Text(16)

	if len(hex)%2 > 0 {
		hex = "0" + hex
	}

	var output string
	for i, char := range hex {
		if i > 0 && i%2 == 0 {
			output = output + ":"
		}
		output = output + string(char)
	}

	return output
}

func (r *SecretReconciler) ExtractCertificateDomains(certificate *x509.Certificate) []string {

	return certificate.DNSNames

}

func (r *SecretReconciler) parseCertificatesFromPEM(certBytes []byte) ([]*CertificateWrapper, error) {
	var certificates []*CertificateWrapper
	rest := certBytes

	for i := 0; len(rest) > 0; i++ {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}

		if block.Type != "CERTIFICATE" {
			continue
		}

		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("could not parse certificate at index %d: %w", i, err)
		}

		pemBytes := pem.EncodeToMemory(block)
		certificates = append(certificates, &CertificateWrapper{
			PEM:  string(pemBytes),
			x509: certificate,
		})
	}

	return certificates, nil
}

func (r *SecretReconciler) buildCertificateChain(certificates []*CertificateWrapper) (*CertificateWrapper, []*CertificateWrapper, error) {
	if len(certificates) == 0 {
		return nil, nil, errors.New("no certificates provided")
	}

	// Single certificate - it's the leaf
	if len(certificates) == 1 {
		return certificates[0], nil, nil
	}

	// Find leaf certificate by checking which certificate is not an issuer of any other
	var leaf *CertificateWrapper
	for _, candidate := range certificates {
		isIssuer := false
		candidateSubject := candidate.x509.Subject.String()

		for _, other := range certificates {
			if candidate == other {
				continue
			}
			if other.x509.Issuer.String() == candidateSubject {
				isIssuer = true
				break
			}
		}

		if !isIssuer {
			leaf = candidate
			break
		}
	}

	if leaf == nil {
		return nil, nil, errors.New("could not identify leaf certificate")
	}

	// Build intermediate chain from leaf to root
	var intermediates []*CertificateWrapper
	current := leaf

	for {
		issuer := r.findCertificateBySubject(current.x509.Issuer.String(), certificates)
		if issuer == nil || issuer == current {
			break
		}
		intermediates = append(intermediates, issuer)
		current = issuer
	}

	return leaf, intermediates, nil
}

func (r *SecretReconciler) findCertificateBySubject(subjectDN string, certificates []*CertificateWrapper) *CertificateWrapper {
	for _, cert := range certificates {
		if cert.x509.Subject.String() == subjectDN {
			return cert
		}
	}
	return nil
}
