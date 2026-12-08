package testutil

import (
	"encoding/json"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
)

// NewCoreScheme returns a runtime scheme with the core/v1 types registered,
// for use with the controller-runtime fake client.
func NewCoreScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	utilruntime.Must(corev1.AddToScheme(s))
	return s
}

type dockerAuth struct {
	Auth  string `json:"auth"`
	Email string `json:"email"`
}

type dockerConfig struct {
	Auths map[string]dockerAuth `json:"auths"`
}

// NewPullSecret returns the cluster pull secret (openshift-config/pull-secret)
// with a cloud.openshift.com auth entry for email.
func NewPullSecret(email string) *corev1.Secret {
	data, err := json.Marshal(dockerConfig{
		Auths: map[string]dockerAuth{
			"cloud.openshift.com": {Auth: "dGVzdDp0ZXN0", Email: email},
		},
	})
	if err != nil {
		panic(fmt.Sprintf("marshal docker config: %v", err))
	}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "pull-secret",
			Namespace: "openshift-config",
		},
		Type: corev1.SecretTypeDockerConfigJson,
		Data: map[string][]byte{
			".dockerconfigjson": data,
		},
	}
}
