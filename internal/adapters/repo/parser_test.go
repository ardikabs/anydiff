package repo

import (
	"strings"
	"testing"

	"github.com/ardikabs/anydiff/pkg/model"
)

func TestParseBytesStatusesBinaryRenamesAndDeterminism(t *testing.T) {
	rawDiff := `diff --git a/README.md b/README.md
index 111..222 100644
--- a/README.md
+++ b/README.md
@@ -1,2 +1,3 @@
 # Title
+Added line
 Old text
diff --git a/new_script.sh b/new_script.sh
new file mode 100755
index 000..333
--- /dev/null
+++ b/new_script.sh
@@ -0,0 +1,2 @@
+#!/usr/bin/env bash
+echo "hello"
diff --git a/legacy.txt b/legacy.txt
deleted file mode 100644
index 444..000
--- a/legacy.txt
+++ /dev/null
@@ -1,2 +0,0 @@
-line one
-line two
diff --git a/old name.go b/new name.go
similarity index 95%
rename from old name.go
rename to new name.go
index 555..666 100644
--- a/old name.go
+++ b/new name.go
@@ -1,2 +1,2 @@
 package app
-// old
+// new
diff --git a/assets/logo.png b/assets/logo.png
new file mode 100644
index 000..777
Binary files /dev/null and b/assets/logo.png differ
`

	d1, err := ParseReader(strings.NewReader(rawDiff))
	if err != nil {
		t.Fatalf("ParseReader: %v", err)
	}
	d2, err := ParseBytes([]byte(rawDiff))
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	if !strings.HasPrefix(d1.InputHash, "sha256:") || d1.InputHash != d2.InputHash {
		t.Fatalf("InputHash mismatch or missing prefix: %q vs %q", d1.InputHash, d2.InputHash)
	}
	if len(d1.Files) != 5 {
		t.Fatalf("expected 5 parsed files, got %d", len(d1.Files))
	}

	if d1.Files[0].Path != "README.md" || d1.Files[0].Status != "modified" || d1.Files[0].Additions != 1 || d1.Files[0].Deletions != 0 {
		t.Fatalf("unexpected file[0]: %+v", d1.Files[0])
	}
	if d1.Files[1].Path != "new_script.sh" || d1.Files[1].Status != "added" || d1.Files[1].Additions != 2 {
		t.Fatalf("unexpected file[1]: %+v", d1.Files[1])
	}
	if d1.Files[2].Path != "legacy.txt" || d1.Files[2].Status != "deleted" || d1.Files[2].Deletions != 2 {
		t.Fatalf("unexpected file[2]: %+v", d1.Files[2])
	}
	if d1.Files[3].Path != "new name.go" || d1.Files[3].OldPath != "old name.go" || d1.Files[3].Status != "renamed" {
		t.Fatalf("unexpected file[3] rename: %+v", d1.Files[3])
	}
	if d1.Files[4].Path != "assets/logo.png" || !d1.Files[4].Binary || d1.Files[4].Status != "added" {
		t.Fatalf("unexpected file[4] binary: %+v", d1.Files[4])
	}
}

func TestParseBytesEmptyAndInvalidInputs(t *testing.T) {
	empty, err := ParseBytes([]byte("   \n  "))
	if err != nil {
		t.Fatalf("expected empty diff to succeed, got %v", err)
	}
	if len(empty.Files) != 0 || !strings.HasPrefix(empty.InputHash, "sha256:") {
		t.Fatalf("unexpected empty diff result: %+v", empty)
	}

	digest, err := Analyze(empty, Options{})
	if err != nil {
		t.Fatalf("Analyze empty: %v", err)
	}
	if digest.HasChanges {
		t.Fatal("expected HasChanges=false on empty diff")
	}

	if _, err := ParseBytes([]byte(`{"format_version":"1.2"}`)); err == nil {
		t.Fatal("expected error for non-diff JSON input")
	}
}

func TestFileCategoryAndRiskTierClassification(t *testing.T) {
	cases := []struct {
		path string
		cat  string
		tier model.RiskTier
	}{
		{".github/workflows/release.yml", "ci", model.RiskTierSecurity},
		{"CODEOWNERS", "other", model.RiskTierSecurity},
		{".gitlab-ci.yml", "ci", model.RiskTierSecurity},
		{"Jenkinsfile", "ci", model.RiskTierSecurity},
		{".anydiff.yaml", "other", model.RiskTierSecurity},
		{".anydiff.yml", "other", model.RiskTierSecurity},
		{"deploy/Dockerfile.prod", "container", model.RiskTierSecurity},
		{"SECURITY.md", "docs", model.RiskTierSecurity},
		{"Makefile", "other", model.RiskTierSecurity},
		{"db/migrations/001_init.sql", "code", model.RiskTierStateful},
		{"schema/users.sql", "code", model.RiskTierStateful},
		{"k8s/ingress-api.yaml", "other", model.RiskTierNetwork},
		{"proxy/nginx.conf", "other", model.RiskTierNetwork},
		{"proxy/envoy.yaml", "other", model.RiskTierNetwork},
		{"proxy/haproxy.cfg", "other", model.RiskTierNetwork},
		{"go.mod", "manifest", model.RiskTierStandard},
		{"go.sum", "lockfile", model.RiskTierStandard},
		{".terraform.lock.hcl", "lockfile", model.RiskTierStandard},
		{"infra/versions.tf", "iac", model.RiskTierStandard},
		{"cmd/api/main.go", "code", model.RiskTierStandard},
		{"docs/intro.md", "docs", model.RiskTierStandard},
	}

	for _, tc := range cases {
		if gotCat := ClassifyFileCategory(tc.path); gotCat != tc.cat {
			t.Errorf("ClassifyFileCategory(%q) = %q, want %q", tc.path, gotCat, tc.cat)
		}
		if gotTier := ClassifyFileRiskTier(tc.path); gotTier != tc.tier {
			t.Errorf("ClassifyFileRiskTier(%q) = %q, want %q", tc.path, gotTier, tc.tier)
		}
	}
}

func TestVersionExtractionAcrossAllEcosystems(t *testing.T) {
	rawDiff := `diff --git a/package.json b/package.json
index 111..222 100644
--- a/package.json
+++ b/package.json
@@ -4,7 +4,7 @@
   "dependencies": {
-    "express": "^4.18.2",
+    "express": "^5.0.0",
-    "lodash": "^4.17.21"
+    "lodash": "*"
   },
   "devDependencies": {
-    "typescript": "^5.3.0"
+    "typescript": "^5.4.2"
   }
diff --git a/charts/app/Chart.yaml b/charts/app/Chart.yaml
index 111..222 100644
--- a/charts/app/Chart.yaml
+++ b/charts/app/Chart.yaml
@@ -2,8 +2,8 @@ apiVersion: v2
 name: app
-version: 1.4.0
-appVersion: "2.1.0"
+version: 2.0.0
+appVersion: "2.1.1"
 dependencies:
   - name: postgresql
-    version: 13.2.0
+    version: 12.9.0
diff --git a/infra/versions.tf b/infra/versions.tf
index 111..222 100644
--- a/infra/versions.tf
+++ b/infra/versions.tf
@@ -1,8 +1,8 @@
 terraform {
-  required_version = ">= 1.5.0"
+  required_version = ">= 1.7.0"
   required_providers {
     aws = {
       source  = "hashicorp/aws"
-      version = "~> 4.67.0"
+      version = "~> 5.0.0"
     }
   }
 }
diff --git a/Dockerfile.prod b/Dockerfile.prod
index 111..222 100644
--- a/Dockerfile.prod
+++ b/Dockerfile.prod
@@ -1,3 +1,3 @@
-FROM localhost:5000/base/node:20-slim
+FROM localhost:5000/base/node:22-slim
+FROM ubuntu
diff --git a/.github/workflows/deploy.yaml b/.github/workflows/deploy.yaml
index 111..222 100644
--- a/.github/workflows/deploy.yaml
+++ b/.github/workflows/deploy.yaml
@@ -6,4 +6,5 @@ steps:
-  - uses: actions/setup-node@v4 # pinned
+  - uses: actions/setup-node@v4
   - with:
-      node-version: '18'
+      node-version: '20'
`

	diff, err := ParseBytes([]byte(rawDiff))
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	digest, err := Analyze(diff, Options{})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	rc := model.RepoChangesFromDigest(digest)

	got := make(map[string]model.RepoVersionChange)
	for _, vc := range rc.VersionChanges {
		got[vc.File+"::"+vc.Component] = vc
	}

	checks := []struct {
		key  string
		eco  string
		bump string
	}{
		{"package.json::express", "npm", "major"},
		{"package.json::lodash", "npm", "unpinned"},
		{"package.json::typescript", "npm", "minor"},
		{"charts/app/Chart.yaml::chart", "helm", "major"},
		{"charts/app/Chart.yaml::appVersion", "helm", "patch"},
		{"charts/app/Chart.yaml::postgresql", "helm", "downgrade"},
		{"infra/versions.tf::terraform", "terraform", "minor"},
		{"infra/versions.tf::aws", "terraform", "major"},
		{"Dockerfile.prod::localhost:5000/base/node", "docker", "major"},
		{"Dockerfile.prod::ubuntu", "docker", "unpinned"},
		{".github/workflows/deploy.yaml::node", "github-actions", "major"},
	}

	for _, c := range checks {
		vc, ok := got[c.key]
		if !ok {
			t.Fatalf("missing version change %s; got=%+v", c.key, got)
		}
		if vc.Ecosystem != c.eco || vc.BumpType != c.bump {
			t.Errorf("%s: got eco=%q bump=%q, want eco=%q bump=%q", c.key, vc.Ecosystem, vc.BumpType, c.eco, c.bump)
		}
	}
}
