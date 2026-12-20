// SPDX-License-Identifier: Apache-2.0

package code

import "testing"

func TestKubernetesSettings(t *testing.T) {
	checkBound(t, "app.yaml", []boundCase{
		{"NGINX ingress", `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  annotations:
    nginx.ingress.kubernetes.io/proxy-ssl-protocols: "TLSv1 TLSv1.2"  # old
    nginx.ingress.kubernetes.io/ssl-ciphers: "ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA"
    cert-manager.io/private-key-algorithm: RSA
    cert-manager.io/private-key-size: "2048"
spec:
  rules: []
`, []string{"6 legacy TLS protocol_configuration at_risk", "6 TLS protocol_configuration unknown", "7 3DES protocol_configuration at_risk", "8 RSA 2048 key_generation at_risk"}},
		{"AWS load balancers", `kind: Ingress
apiVersion: networking.k8s.io/v1
metadata:
  annotations: {alb.ingress.kubernetes.io/ssl-policy: ELBSecurityPolicy-2016-08, other: x}
---
apiVersion: v1
kind: Service
metadata:
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy: ELBSecurityPolicy-TLS13-1-2-PQ-2025-09
--- # the next
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  annotations:
    alb.ingress.kubernetes.io/ssl-policy: "{{ .Values.policy }}"
`, []string{"4 legacy TLS protocol_configuration at_risk", "10 X25519MLKEM768 key_establishment unknown", "16 TLS protocol_configuration unknown"}},
		{"certificates", `apiVersion: cert-manager.io/v1
kind: Certificate
spec:
  privateKey:
    algorithm: ECDSA
    size: 256
---
apiVersion: cert-manager.io/v1
kind: Certificate
spec:
  privateKey: {size: 1024, algorithm: RSA}
---
apiVersion: cert-manager.io/v1
kind: Certificate
spec:
  secretName: shop
---
apiVersion: cert-manager.io/v1
kind: Certificate
spec:
  privateKey:
    algorithm: MLDSA
    size: 65
---
apiVersion: cert-manager.io/v1
kind: Certificate
spec:
  privateKey:
    algorithm: ${ALGORITHM}
---
apiVersion: cert-manager.io/v1
kind: Certificate
spec:
  {{- with .Values.key }}
  privateKey: {{ toYaml . | nindent 4 }}
  {{- end }}
---
apiVersion: example.org/v1
kind: Certificate
spec:
  privateKey:
    algorithm: RSA
`, []string{"5 ECC P-256 key_generation at_risk", "11 RSA 1024 key_generation at_risk", "14 RSA key_generation at_risk", "22 ML-DSA 65 signature unknown",
			"29 key_generation unknown", "32 key_generation unknown"}},
		{"other settings", `apiVersion: v1
kind: ConfigMap
data:
  ssl-protocols: TLSv1.1 TLSv1.2
  ssl-ecdh-curve: X25519MLKEM768:X25519
---
apiVersion: traefik.io/v1alpha1
kind: TLSOption
spec:
  minVersion: VersionTLS10
  cipherSuites:
    - TLS_RSA_WITH_3DES_EDE_CBC_SHA
    - TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
  curvePreferences: [X25519MLKEM768, X25519]
---
apiVersion: networking.istio.io/v1
kind: Gateway
spec:
  servers:
  - port: {number: 443}
    tls:
      minProtocolVersion: TLSV1_1
---
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
tlsMinVersion: VersionTLS13
---
apiVersion: v1
kind: Pod
spec:
  containers:
  - name: kube-apiserver
    command:
    - kube-apiserver
    - --tls-min-version=VersionTLS11
    - "--tls-cipher-suites=TLS_RSA_WITH_RC4_128_SHA,TLS_AES_128_GCM_SHA256"
`, []string{"4 legacy TLS protocol_configuration at_risk", "4 TLS protocol_configuration unknown", "5 X25519MLKEM768 key_establishment unknown",
			"10 legacy TLS protocol_configuration at_risk", "12 3DES protocol_configuration at_risk", "14 X25519MLKEM768 key_establishment unknown",
			"22 legacy TLS protocol_configuration at_risk", "26 TLS protocol_configuration unknown", "35 legacy TLS protocol_configuration at_risk", "36 RC4 protocol_configuration at_risk"}},
		{"a list and a document in JSON", `apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: Secret
  metadata:
    annotations:
      alb.ingress.kubernetes.io/ssl-policy: ELBSecurityPolicy-2016-08
- apiVersion: cert-manager.io/v1
  kind: Certificate
  spec:
    privateKey:
      algorithm: Ed25519
---
{"apiVersion": "cert-manager.io/v1", "kind": "Certificate",
 "spec": {"privateKey": {
   "algorithm": "RSA", "size": 3072}}}
`, []string{"13 Ed25519 signature at_risk", "17 RSA 3072 key_generation at_risk"}},
		{"a text block and templates", `{{- if .Values.enabled }}
apiVersion: v1
kind: ConfigMap
metadata:
  name: "{{ include "shop.name" . }}"
data:
  note: |
    ssl-protocols: TLSv1
{{- if .Values.more }}
    ssl-ciphers: RC4-SHA
{{- end }}
    "unclosed
  # ssl-protocols: SSLv3
  ssl-protocols: TLSv1.1
{{- end }}
`, []string{"14 legacy TLS protocol_configuration at_risk"}},
		{"nothing to find", `apiVersion: v1
kind: ConfigMap
metadata:
  name: ssl-protocols
  labels: {ssl-protocols: TLSv1}
data:
  algorithm: RSA
  minVersion: "1.0"
  ssl-ciphers: HIGH
`, nil},
		{"a secret", `apiVersion: v1
kind: Secret
metadata:
  annotations:
    nginx.ingress.kubernetes.io/ssl-ciphers: RC4-SHA
stringData:
  ssl-protocols: TLSv1
`, nil},
	})
}

func TestHelmValues(t *testing.T) {
	checkBound(t, "values-production.yaml", []boundCase{
		{"values", `# Settings of the shop.
controller:
  config:
    ssl-protocols: "TLSv1 TLSv1.1"
    ssl-ciphers: ""
ingress:
  annotations:
    alb.ingress.kubernetes.io/ssl-policy: ELBSecurityPolicy-TLS-1-1-2017-01
certificate:
  privateKey:
    algorithm: RSA
    size: 2048
other:
  algorithm: RSA
  password: synthetic-value
`, []string{"4 legacy TLS protocol_configuration at_risk", "4 legacy TLS protocol_configuration at_risk", "8 legacy TLS protocol_configuration at_risk", "11 RSA 2048 key_generation at_risk"}},
	})
}
