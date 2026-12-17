// free signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useState } from "react";
import { Dialog, Tabs } from "radix-ui";
import { useQuery } from "@tanstack/react-query";
import { Check, Copy, Cpu, GitBranch, Loader2, Terminal, X } from "lucide-react";
import { api } from "@/lib/api";
import { CodeBlock } from "./CodeBlock";

const CLI_SNIPPET = `# Install QuantumPatch CLI (from GitHub until it is published on PyPI)
uv tool install --with "quantumpatch-engine @ git+https://github.com/Abbas-coding/quantumpatch.git#subdirectory=packages/engine" \\
  "quantumpatch @ git+https://github.com/Abbas-coding/quantumpatch.git#subdirectory=packages/cli"

# Create quantumpatch.yaml policy config & scan PR diff
quantumpatch init .
quantumpatch scan . --diff origin/main...HEAD --format sarif --out results.sarif --cbom-out cbom.json

# Auto-fix Tier-1 crypto safely with py_compile / node --check + re-scan
quantumpatch fix . --tier1 --verify`;

const MCP_SNIPPET = `{
  "mcpServers": {
    "quantumpatch": {
      "command": "quantumpatch-mcp",
      "args": []
    }
  }
}`;

function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* ignore clipboard refusal */
    }
  };
  return (
    <button
      type="button"
      onClick={copy}
      className="inline-flex items-center gap-1.5 rounded-md border border-abyss-3 px-2.5 py-1 text-xs text-vellum/90 hover:border-lattice/50"
    >
      {copied ? <Check className="size-3.5 text-seaglass" /> : <Copy className="size-3.5 text-mist" />}
      {copied ? "Copied" : label}
    </button>
  );
}

export function CiConfigDialog({ scanId }: { scanId: string }) {
  const [open, setOpen] = useState(false);
  const ci = useQuery({
    queryKey: ["ci-config", scanId],
    queryFn: () => api.getCiConfig(scanId),
    enabled: open,
  });

  return (
    <Dialog.Root open={open} onOpenChange={setOpen}>
      <Dialog.Trigger className="inline-flex items-center gap-2 rounded-md border border-abyss-3 bg-abyss-2 px-3.5 py-2.5 text-sm font-medium text-vellum/90 hover:border-lattice/50 hover:text-vellum focus-visible:outline focus-visible:outline-lattice">
        <GitBranch className="size-4 text-signal" /> CI / MCP setup
      </Dialog.Trigger>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-black/65 backdrop-blur-[2px] data-[state=open]:animate-[qp-fade_.2s_ease-out]" />
        <Dialog.Content
          aria-describedby={undefined}
          className="fixed left-1/2 top-1/2 z-50 flex max-h-[86dvh] w-[min(94vw,820px)] -translate-x-1/2 -translate-y-1/2 flex-col rounded-xl border border-abyss-3 bg-abyss shadow-2xl shadow-black outline-none data-[state=open]:animate-[qp-pop_.22s_cubic-bezier(.16,1,.3,1)]"
        >
          <header className="flex items-center justify-between gap-4 border-b border-abyss-3 px-5 py-4">
            <div>
              <Dialog.Title className="text-base font-semibold">CI/CD Gate, CLI & IDE MCP Setup</Dialog.Title>
              <p className="mt-0.5 text-xs text-mist">
                Run the exact same engine in pull requests, terminal workflows, or Cursor / Claude Code.
              </p>
            </div>
            <Dialog.Close
              className="rounded-md p-1.5 text-mist hover:bg-abyss-3 hover:text-vellum"
              aria-label="Close"
            >
              <X className="size-4" />
            </Dialog.Close>
          </header>

          <div className="qp-scroll flex-1 overflow-y-auto p-5">
            <Tabs.Root defaultValue="actions">
              <Tabs.List className="mb-4 inline-flex rounded-lg border border-abyss-3 bg-abyss-2 p-1 text-xs">
                <Tabs.Trigger
                  value="actions"
                  className="inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-mist data-[state=active]:bg-abyss-3 data-[state=active]:text-vellum"
                >
                  <GitBranch className="size-3.5" /> GitHub Actions
                </Tabs.Trigger>
                <Tabs.Trigger
                  value="cli"
                  className="inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-mist data-[state=active]:bg-abyss-3 data-[state=active]:text-vellum"
                >
                  <Terminal className="size-3.5" /> CLI
                </Tabs.Trigger>
                <Tabs.Trigger
                  value="mcp"
                  className="inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-mist data-[state=active]:bg-abyss-3 data-[state=active]:text-vellum"
                >
                  <Cpu className="size-3.5" /> IDE MCP
                </Tabs.Trigger>
              </Tabs.List>

              <Tabs.Content value="actions" className="space-y-4 outline-none">
                {ci.isPending && (
                  <div className="flex items-center gap-2 py-8 text-sm text-mist">
                    <Loader2 className="size-4 animate-spin text-lattice" /> Generating workflow…
                  </div>
                )}
                {ci.data && (
                  <>
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs text-mist">.github/workflows/quantumpatch.yml</span>
                      <CopyButton text={ci.data.workflow_yaml} label="Copy YAML" />
                    </div>
                    <div className="overflow-hidden rounded-lg border border-abyss-3 bg-[#0d1117]">
                      <CodeBlock code={ci.data.workflow_yaml} lang="yaml" />
                    </div>
                    <div className="rounded-lg border border-abyss-3 bg-abyss-2 p-3.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-xs font-medium text-vellum/90">README Readiness Badge</span>
                        <CopyButton text={ci.data.badge_markdown} label="Copy Markdown" />
                      </div>
                      <pre className="mt-2 overflow-x-auto rounded bg-abyss px-3 py-2 font-mono text-xs text-lattice">
                        {ci.data.badge_markdown}
                      </pre>
                    </div>
                  </>
                )}
              </Tabs.Content>

              <Tabs.Content value="cli" className="space-y-3 outline-none">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs text-mist">Zero LLM cost deterministic PR gating & local verification</span>
                  <CopyButton text={CLI_SNIPPET} label="Copy commands" />
                </div>
                <div className="overflow-hidden rounded-lg border border-abyss-3 bg-[#0d1117]">
                  <CodeBlock code={CLI_SNIPPET} lang="text" />
                </div>
              </Tabs.Content>

              <Tabs.Content value="mcp" className="space-y-3 outline-none">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs text-mist">
                    Add to Cursor, Claude Code, Windsurf, or VS Code MCP config (`stdio` transport)
                  </span>
                  <CopyButton text={MCP_SNIPPET} label="Copy JSON" />
                </div>
                <div className="overflow-hidden rounded-lg border border-abyss-3 bg-[#0d1117]">
                  <CodeBlock code={MCP_SNIPPET} lang="json" />
                </div>
              </Tabs.Content>
            </Tabs.Root>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
