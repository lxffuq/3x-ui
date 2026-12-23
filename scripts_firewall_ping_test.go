package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Excerpts of the rules files shipped by ufw 0.36.2 (Ubuntu 24.04). Only the
// input chain's echo-request rule decides whether the server answers ping.
const (
	stockBeforeRules = `*filter
:ufw-before-input - [0:0]
:ufw-before-forward - [0:0]
# ok icmp codes for INPUT
-A ufw-before-input -p icmp --icmp-type destination-unreachable -j ACCEPT
-A ufw-before-input -p icmp --icmp-type time-exceeded -j ACCEPT
-A ufw-before-input -p icmp --icmp-type parameter-problem -j ACCEPT
-A ufw-before-input -p icmp --icmp-type echo-request -j ACCEPT

# ok icmp code for FORWARD
-A ufw-before-forward -p icmp --icmp-type time-exceeded -j ACCEPT
-A ufw-before-forward -p icmp --icmp-type echo-request -j ACCEPT
COMMIT
`
	stockBefore6Rules = `*filter
:ufw6-before-input - [0:0]
-A ufw6-before-input -p icmpv6 --icmpv6-type echo-reply -j ACCEPT
-A ufw6-before-input -p icmpv6 --icmpv6-type neighbor-solicitation -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-input -p icmpv6 --icmpv6-type echo-request -j ACCEPT
-A ufw6-before-output -p icmpv6 --icmpv6-type echo-request -j ACCEPT
-A ufw6-before-forward -p icmpv6 --icmpv6-type echo-request -j ACCEPT
COMMIT
`
	pingRule4 = "-A ufw-before-input -p icmp --icmp-type echo-request -j "
	pingRule6 = "-A ufw6-before-input -p icmpv6 --icmpv6-type echo-request -j "
)

func withPingTarget(rules, rule, target string) string {
	return strings.Replace(rules, rule+"ACCEPT", rule+target, 1)
}

func TestFirewallMenuTogglePing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("menu regressions require a POSIX environment; run under Linux or WSL")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal("bash is required for the menu regression tests")
	}
	sourceBytes, err := os.ReadFile("x-ui.sh")
	if err != nil {
		t.Fatal(err)
	}
	driver := `set -u
red= green= yellow= plain=
ufw_rules_folder=$TEST_DIR/ufw
LOGE() { printf 'ERR %s\n' "$*"; }
LOGI() { printf 'INF %s\n' "$*"; }
unset LC_ALL
ufw() {
    printf '%s\n' "$*" >> "$TEST_DIR/ufw-calls"
    # Like ufw on a non-English VPS: the status line is only English in the C locale.
    if [[ $1 == status && ${LC_ALL-} == C ]]; then cat "$TEST_DIR/ufw-status"; fi
    if [[ $1 == status && ${LC_ALL-} != C ]]; then sed 's/^Status:/Состояние:/' "$TEST_DIR/ufw-status"; fi
    if [[ $1 == reload && -f $TEST_DIR/reload-fails ]]; then return 1; fi
    return 0
}
`
	for _, name := range []string{"confirm", "ufw_ping_rule", "ufw_ping_target", "toggle_ping"} {
		definition := menuBasePathFunction(string(sourceBytes), name)
		if definition == "" {
			t.Fatalf("x-ui.sh has no %s function", name)
		}
		driver += definition
	}
	driver += "toggle_ping\n"

	const active, inactive = "Status: active\n", "Status: inactive\n"
	tests := []struct {
		name, input, status    string
		before, before6        string
		want, want6, message   string
		noRules, reload, fails bool
		reloadFails            bool
	}{
		{
			name: "block answered ping", input: "y\n", status: active,
			before: stockBeforeRules, before6: stockBefore6Rules,
			want:    withPingTarget(stockBeforeRules, pingRule4, "DROP"),
			want6:   withPingTarget(stockBefore6Rules, pingRule6, "DROP"),
			message: "INF Ping 现已被屏蔽。", reload: true,
		},
		{
			name: "allow blocked ping", input: "y\n", status: active,
			before:  withPingTarget(stockBeforeRules, pingRule4, "DROP"),
			before6: withPingTarget(stockBefore6Rules, pingRule6, "DROP"),
			want:    stockBeforeRules, want6: stockBefore6Rules,
			message: "INF Ping 现已允许。", reload: true,
		},
		{
			name: "Enter keeps ping answered", input: "\n", status: active,
			before: stockBeforeRules, before6: stockBefore6Rules,
			want: stockBeforeRules, want6: stockBefore6Rules,
			message: "当前会响应 Ping",
		},
		{
			name: "inactive firewall is not reloaded", input: "y\n", status: inactive,
			before: stockBeforeRules, before6: stockBefore6Rules,
			want:    withPingTarget(stockBeforeRules, pingRule4, "DROP"),
			want6:   withPingTarget(stockBefore6Rules, pingRule6, "DROP"),
			message: "将在启用后生效",
		},
		{
			name: "hand-edited IPv4 rule is left alone", input: "y\n", status: active,
			before:  strings.Replace(stockBeforeRules, pingRule4+"ACCEPT\n", "", 1),
			before6: stockBefore6Rules,
			want:    strings.Replace(stockBeforeRules, pingRule4+"ACCEPT\n", "", 1),
			want6:   stockBefore6Rules,
			message: "未找到 echo-request 规则", fails: true,
		},
		{
			name: "missing IPv6 rule is reported", input: "y\n", status: active,
			before:  stockBeforeRules,
			before6: strings.Replace(stockBefore6Rules, pingRule6+"ACCEPT\n", "", 1),
			want:    withPingTarget(stockBeforeRules, pingRule4, "DROP"),
			want6:   strings.Replace(stockBefore6Rules, pingRule6+"ACCEPT\n", "", 1),
			message: "ERR 无法更新 ", reload: true, fails: true,
		},
		{
			name: "failed reload is reported", input: "y\n", status: active, reloadFails: true,
			before: stockBeforeRules, before6: stockBefore6Rules,
			want:    withPingTarget(stockBeforeRules, pingRule4, "DROP"),
			want6:   withPingTarget(stockBefore6Rules, pingRule6, "DROP"),
			message: "ERR ufw 重新加载失败", reload: true, fails: true,
		},
		{
			name: "ufw not installed", input: "y\n", status: inactive, noRules: true,
			message: "ERR 未安装 ufw", fails: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			rulesDir := filepath.Join(dir, "ufw")
			if err := os.Mkdir(rulesDir, 0o700); err != nil {
				t.Fatal(err)
			}
			files := map[string]string{filepath.Join(dir, "ufw-status"): tt.status, filepath.Join(dir, "ufw-calls"): ""}
			if tt.reloadFails {
				files[filepath.Join(dir, "reload-fails")] = ""
			}
			if !tt.noRules {
				files[filepath.Join(rulesDir, "before.rules")] = tt.before
				files[filepath.Join(rulesDir, "before6.rules")] = tt.before6
			}
			for path, content := range files {
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bash, "-c", driver)
			cmd.Stdin = strings.NewReader(tt.input)
			cmd.Env = append(os.Environ(), "TEST_DIR="+dir)
			output, runErr := cmd.CombinedOutput()
			if (runErr != nil) != tt.fails {
				t.Errorf("exit error = %v, want failure %v; output:\n%s", runErr, tt.fails, output)
			}
			if !strings.Contains(string(output), tt.message) {
				t.Errorf("output is missing %q:\n%s", tt.message, output)
			}
			if tt.fails && strings.Contains(string(output), "Ping 现已") {
				t.Errorf("a failed change still reports success:\n%s", output)
			}
			if !tt.noRules {
				for name, want := range map[string]string{"before.rules": tt.want, "before6.rules": tt.want6} {
					got, err := os.ReadFile(filepath.Join(rulesDir, name))
					if err != nil {
						t.Fatal(err)
					}
					if string(got) != want {
						t.Errorf("%s =\n%s\nwant\n%s", name, got, want)
					}
				}
				entries, err := os.ReadDir(rulesDir)
				if err != nil {
					t.Fatal(err)
				}
				if len(entries) != 2 {
					t.Errorf("%s holds %v, want only before.rules and before6.rules", rulesDir, entries)
				}
			}
			calls, err := os.ReadFile(filepath.Join(dir, "ufw-calls"))
			if err != nil {
				t.Fatal(err)
			}
			if reloaded := strings.Contains(string(calls), "reload\n"); reloaded != tt.reload {
				t.Errorf("ufw reload called = %v, want %v; ufw calls:\n%s", reloaded, tt.reload, calls)
			}
		})
	}
}
