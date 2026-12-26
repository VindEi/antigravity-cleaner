package patcher

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPatchVsCodeExtensionClassic(t *testing.T) {
	tempDir := t.TempDir()
	extJs := filepath.Join(tempDir, "extension.js")

	fakeContent := `
const isChannelChanged = manifestFetched && lastInstalledUrl !== releaseBaseUrl;
outputChannel.appendLine('[INSTALL] Checking Antigravity releases...');
const target = options.targetPathOverride;
`
	if err := os.WriteFile(extJs, []byte(fakeContent), 0644); err != nil {
		t.Fatalf("failed to write fake extension.js: %v", err)
	}

	res, err := PatchVsCodeExtension(extJs)
	if err != nil {
		t.Fatalf("PatchVsCodeExtension failed: %v", err)
	}
	if !strings.Contains(res, "Successfully patched") {
		t.Errorf("unexpected result: %s", res)
	}

	// Test already patched
	res2, err2 := PatchVsCodeExtension(extJs)
	if err2 != nil || !strings.Contains(res2, "Already patched") {
		t.Errorf("expected already patched, got res: %s, err: %v", res2, err2)
	}
}

func TestPatchVsCodeExtensionV110Minified(t *testing.T) {
	tempDir := t.TempDir()
	extJs := filepath.Join(tempDir, "extension.js")

	fakeContent := `
let Sc=Qa&&Md&&a&&!ed;Sc&&g.appendLine(` + "`" + `[INSTALL] Release channel change detected (last installed URL: '${sc}', target URL: '${Na}'). Forcing backend binary re-download.` + "`" + `);
if(!Sc&&Qa) return B;
`
	if err := os.WriteFile(extJs, []byte(fakeContent), 0644); err != nil {
		t.Fatalf("failed to write fake extension.js: %v", err)
	}

	res, err := PatchVsCodeExtension(extJs)
	if err != nil {
		t.Fatalf("PatchVsCodeExtension failed on 1.10.0 minified: %v", err)
	}
	if !strings.Contains(res, "Successfully patched") {
		t.Errorf("unexpected result: %s", res)
	}

	// Test already patched
	res2, err2 := PatchVsCodeExtension(extJs)
	if err2 != nil || !strings.Contains(res2, "Already patched") {
		t.Errorf("expected already patched, got res: %s, err: %v", res2, err2)
	}
}

func TestPatchVsCodeExtensionReal110File(t *testing.T) {
	realPath := "/tmp/ext-1.10.0/extension/extension.js"
	if _, err := os.Stat(realPath); os.IsNotExist(err) {
		t.Skip("real 1.10.0 file not found, skipping")
	}

	tempDir := t.TempDir()
	testCopy := filepath.Join(tempDir, "extension.js")
	data, err := os.ReadFile(realPath)
	if err != nil {
		t.Fatalf("failed to read real file: %v", err)
	}
	if err := os.WriteFile(testCopy, data, 0644); err != nil {
		t.Fatalf("failed to copy real file: %v", err)
	}

	res, err := PatchVsCodeExtension(testCopy)
	if err != nil {
		t.Fatalf("PatchVsCodeExtension failed on real 1.10.0: %v", err)
	}
	t.Logf("Result on real 1.10.0: %s", res)

	// Verify idempotency
	res2, err2 := PatchVsCodeExtension(testCopy)
	if err2 != nil || !strings.Contains(res2, "Already patched") {
		t.Errorf("expected already patched on real 1.10.0, got: %s (err: %v)", res2, err2)
	}
}

func TestPatchVsCodeExtensionV114Minified(t *testing.T) {
	tempDir := t.TempDir()
	extJs := filepath.Join(tempDir, "extension.js")

	fakeContent := "let rh=sa&&Ud&&a&&!Mi&&!g;rh&&(Ld&&ii&&m.appendLine(`[INSTALL] Custom release URL override active ('${Cj}' -> '${kb}'); allowing downgrade from v${Ic} to v${ac}.`),m.appendLine(`[INSTALL] Release channel change detected (last installed URL: '${Cj}', target URL: '${kb}'). Forcing backend binary re-download.`));"
	if err := os.WriteFile(extJs, []byte(fakeContent), 0644); err != nil {
		t.Fatalf("failed to write fake v1.14.0 extension.js: %v", err)
	}

	res, err := PatchVsCodeExtension(extJs)
	if err != nil {
		t.Fatalf("PatchVsCodeExtension failed on v1.14.0 minified: %v", err)
	}
	if !strings.Contains(res, "Successfully patched") {
		t.Errorf("unexpected result: %s", res)
	}

	patchedBytes, err := os.ReadFile(extJs)
	if err != nil {
		t.Fatalf("failed to read patched file: %v", err)
	}
	if !strings.Contains(string(patchedBytes), "let rh = false; /*patched:channel_lock*/") {
		t.Errorf("expected channel lock replacement, got: %s", string(patchedBytes))
	}

	res2, err2 := PatchVsCodeExtension(extJs)
	if err2 != nil || !strings.Contains(res2, "Already patched") {
		t.Errorf("expected already patched on v1.14.0, got res: %s, err: %v", res2, err2)
	}
}

func TestResolveHomebrewAgyWrapper(t *testing.T) {
	root := t.TempDir()
	verDir := filepath.Join(root, "Caskroom", "antigravity-cli", "1.6.0")
	wrapDir := filepath.Join(verDir, ".homebrew-command-wrappers")
	if err := os.MkdirAll(wrapDir, 0755); err != nil {
		t.Fatal(err)
	}
	realBin := filepath.Join(verDir, "antigravity")
	if err := os.WriteFile(realBin, []byte("\x7fELF"), 0755); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(wrapDir, "agy")
	script := "#!/bin/bash\nAGY_CLI_DISABLE_AUTO_UPDATE=\"true\" exec \"" + realBin + "\" \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	got := resolveHomebrewAgyWrapper(wrapper)
	want, _ := filepath.EvalSymlinks(realBin)
	if got != want {
		t.Fatalf("expected %q, got %q", want, got)
	}
}

func TestPatchVSCodeAgyBackend(t *testing.T) {
	home := t.TempDir()
	binDir := filepath.Join(home, ".gemini", "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	// Minimal ELF binary with cliGateX64 pattern
	binData := make([]byte, 128)
	copy(binData, "\x7fELF")
	// Unpatched cliGateX64: 48 85 c0 0f 84 11 22 33 44 80 78 08 00 0f 85 55 66 77 88
	copy(binData[64:], []byte{0x48, 0x85, 0xc0, 0x0f, 0x84, 0x11, 0x22, 0x33, 0x44, 0x80, 0x78, 0x08, 0x00, 0x0f, 0x85, 0x55, 0x66, 0x77, 0x88})
	agyPath := filepath.Join(binDir, "agy")
	if err := os.WriteFile(agyPath, binData, 0755); err != nil {
		t.Fatal(err)
	}

	res, err := patchVSCodeAgyBackend(home)
	if err != nil {
		t.Fatalf("patchVSCodeAgyBackend failed: %v", err)
	}
	if !strings.Contains(res, "Successfully patched") {
		t.Fatalf("unexpected result: %s", res)
	}

	res2, err2 := patchVSCodeAgyBackend(home)
	if err2 != nil || !strings.Contains(res2, "Already patched") {
		t.Fatalf("expected Already patched on second run, got %q (err=%v)", res2, err2)
	}
}
