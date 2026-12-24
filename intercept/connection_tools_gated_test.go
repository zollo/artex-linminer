package intercept

import "testing"

// The target gate is fail-safe: every tool not named in noTargetTools is scanned
// for a declared target, so a new tool is gated by default. TestDomainToolsDeclareNoTarget
// (in package agent) pins the negative side — the platform's own record tools declare
// no target. This test pins the POSITIVE side: each built-in surface that actually
// opens a connection (and the dispatcher that runs MCP/deferred tools) is read by
// ExtractTargets as naming its target, and none of them is ever in noTargetTools.
//
// If someone adds a connection tool to noTargetTools, or changes extractDeclared so a
// connection tool's target field stops being read, this test fails — the tool would
// then reach the network without the gate seeing a destination to approve.
func TestConnectionToolsAreTargetScanned(t *testing.T) {
	cases := []struct {
		name  string
		tool  string
		input string
		want  string // a host the gate must surface from the declared input
	}{
		{"webfetch url field", "WebFetch", `{"url":"https://app.example.com/login"}`, "app.example.com"},
		{"bash command scan", "Bash", `{"command":"curl -s https://fetch.example.com/x"}`, "fetch.example.com"},
		{"monitor command scan", "Monitor", `{"command":"curl https://mon.example.com/y"}`, "mon.example.com"},
		{"shell_open command scan", "shell_open", `{"command":"curl https://open.example.com/z"}`, "open.example.com"},
		{"shell_send text scan", "shell_send", `{"text":"GET https://send.example.com/q HTTP/1.1"}`, "send.example.com"},
		// The dispatcher for every MCP / deferred tool: the gate unwraps it and reads
		// the inner call, so a connection smuggled through it is still scanned.
		{"execute_extra_tool unwraps inner", executeExtraTool, `{"tool_name":"mcp_http_probe","params":{"url":"https://mcp.example.com/u"}}`, "mcp.example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if noTargetTools[tc.tool] {
				t.Fatalf("%s is a connection/dispatch tool but sits in noTargetTools (the gate would never scan it)", tc.tool)
			}
			targets := ExtractTargets(tc.tool, []byte(tc.input))
			if len(targets) == 0 {
				t.Fatalf("ExtractTargets(%s) found no target in %s; the gate has nothing to approve", tc.tool, tc.input)
			}
			found := false
			for _, tg := range targets {
				if tg.Host == tc.want {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("ExtractTargets(%s) = %+v, want a target with host %q", tc.tool, targets, tc.want)
			}
		})
	}
}
