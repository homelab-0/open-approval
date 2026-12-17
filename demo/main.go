// Command demo runs the pieces of open-approval's Compose demo: the seed,
// the fake CRM MCP server and the scripted demo agent.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/homelab-0/open-approval/demo/agent"
	"github.com/homelab-0/open-approval/demo/fakecrm"
	"github.com/homelab-0/open-approval/demo/seed"
)

const usage = `Usage: demo <command>

Commands:
  seed --policy-template FILE --out DIR [--service-url URL] [--crm-url URL]
       [--gate-wait SECONDS]
          Generate the gate tokens, the gate's Integration token and the fake
          CRM's credential, and write the gate configuration and the Tenant
          Policy. Does nothing if DIR is already seeded.
  fakecrm [--mcp-addr ADDR] [--page-addr ADDR] --credential-file FILE
          Serve the fake CRM: MCP for the gate, and a page with the contacts
          and the change log.
  agent [--gate URL] [--tokens DIR] RUNTIME TOOL [JSON-ARGUMENTS]
          Call one tool through the MCP Gate as the Runtime and print the
          tool result exactly as a model would receive it.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(stdout, usage)
		return 0
	}
	fs := flag.NewFlagSet("demo "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	var err error
	switch args[0] {
	case "seed":
		var o seed.Options
		fs.StringVar(&o.PolicyTemplate, "policy-template", "", "the Tenant Policy template")
		fs.StringVar(&o.Out, "out", "", "the directory to write into")
		fs.StringVar(&o.ServiceURL, "service-url", "http://open-approval:8081", "the Integration API, as the gate reaches it")
		fs.StringVar(&o.CRMURL, "crm-url", "http://fakecrm:8000/mcp", "the fake CRM's MCP endpoint, as the gate reaches it")
		fs.IntVar(&o.GateWait, "gate-wait", 0, "how many seconds the gate waits for a decision; 0 leaves the gate's default")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || o.PolicyTemplate == "" || o.Out == "" {
			fs.Usage()
			return 2
		}
		var seeded bool
		if seeded, err = seed.Run(o); err == nil {
			if seeded {
				fmt.Fprintf(stdout, "seeded %s\n", o.Out)
			} else {
				fmt.Fprintf(stdout, "%s is already seeded; leaving it as it is\n", o.Out)
			}
		}
	case "fakecrm":
		mcpAddr := fs.String("mcp-addr", ":8000", "where the gate reaches the CRM over MCP")
		pageAddr := fs.String("page-addr", ":8001", "where people see the contacts and the change log")
		credentialFile := fs.String("credential-file", "", "the file holding the credential the gate presents")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *credentialFile == "" {
			fs.Usage()
			return 2
		}
		err = fakecrm.Serve(ctx, *mcpAddr, *pageAddr, *credentialFile, stderr)
	case "agent":
		gateURL := fs.String("gate", "http://gate:8090/fakecrm/mcp", "the gated MCP server")
		tokens := fs.String("tokens", "/etc/agent", "the directory holding each Runtime's gate token")
		if fs.Parse(args[1:]) != nil || fs.NArg() < 2 || fs.NArg() > 3 {
			fs.Usage()
			return 2
		}
		var arguments map[string]any
		if fs.NArg() == 3 {
			if err := json.Unmarshal([]byte(fs.Arg(2)), &arguments); err != nil {
				fmt.Fprintf(stderr, "demo agent: the arguments must be a JSON object: %v\n", err)
				return 2
			}
		}
		err = agent.Call(ctx, agent.Options{GateURL: *gateURL, TokenDir: *tokens, Runtime: fs.Arg(0)}, fs.Arg(1), arguments, stdout)
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "demo %s: %v\n", args[0], err)
		return 1
	}
	return 0
}
