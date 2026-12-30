// SPDX-License-Identifier: Apache-2.0
// Runs only against the disposable kind cluster created by run.sh.
package main

import (
	"fmt"
	"net/http"
	"os"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/falcosecurity/falco-talon/actionners/kubernetes/evict"
	"github.com/falcosecurity/falco-talon/internal/events"
	k8s "github.com/falcosecurity/falco-talon/internal/kubernetes/client"
	"github.com/falcosecurity/falco-talon/internal/rules"
)

type recorder struct {
	http.RoundTripper
	writes []int
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	path := req.URL.Path
	if req.Method != http.MethodGet && (req.Method != http.MethodPost || !strings.HasSuffix(path, "/eviction")) {
		panic("unexpected verb or endpoint")
	}
	res, err := r.RoundTripper.RoundTrip(req)
	if err == nil {
		fmt.Printf("%s %s -> %d\n", req.Method, path, res.StatusCode)
		if req.Method == http.MethodPost {
			r.writes = append(r.writes, res.StatusCode)
		}
	}
	return res, err
}

func main() {
	const ns = "evict-check"
	raw, err := clientcmd.LoadFromFile(os.Getenv("KUBECONFIG"))
	if err != nil || !strings.HasPrefix(raw.CurrentContext, "kind-talon-check-") || raw.CurrentContext != "kind-"+os.Getenv("LAB_NAME") {
		panic("expected isolated kind context")
	}
	cfg, err := clientcmd.NewDefaultClientConfig(*raw, &clientcmd.ConfigOverrides{}).ClientConfig()
	if err != nil {
		panic(err)
	}
	cfg.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:" + ns + ":reviewer"}
	var wire recorder
	cfg.Wrap(func(rt http.RoundTripper) http.RoundTripper { wire.RoundTripper = rt; return &wire })
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		panic(err)
	}
	event := &events.Event{OutputFields: map[string]any{"k8s.ns.name": ns, "k8s.pod.name": os.Args[2]}}
	action := &rules.Action{Parameters: map[string]any{"max_wait_period": 30, "grace_period_seconds": 1}}
	a := evict.Register()
	if err := a.Checks(event, action); err != nil {
		panic(err)
	}
	if err := a.CheckParameters(action); err != nil {
		panic(err)
	}
	result, _, err := a.RunWithClient(k8s.Client{Clientset: client}, event, action)
	fmt.Printf("%s / %s / %s / %v\n", os.Args[1], result.Status, result.Output, err)
	switch os.Args[1] {
	case "uncovered":
		if result.Status == "ignored" && err == nil && len(wire.writes) == 0 {
			return
		}
	case "blocked":
		if result.Status == "failure" && apierrors.IsTooManyRequests(err) && strings.Contains(strings.ToLower(err.Error()), "disruption budget") && len(wire.writes) == 1 && wire.writes[0] == 429 {
			return
		}
	case "allowed":
		if err == nil && result.Status == "success" && strings.Contains(result.Output, "original pod removed") && len(wire.writes) == 1 && wire.writes[0] == 201 {
			return
		}
	}
	panic("outcome did not match the scenario")
}
