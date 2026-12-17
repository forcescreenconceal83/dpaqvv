// free signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useEffect, useState } from "react";
import type { Highlighter } from "shiki";

let highlighterPromise: Promise<Highlighter> | null = null;
const LANGS = ["python", "javascript", "typescript", "java", "go", "json", "yaml", "markdown"];

function getHighlighter() {
  highlighterPromise ??= import("shiki").then(({ createHighlighter }) =>
    createHighlighter({ themes: ["github-dark-default"], langs: LANGS }),
  );
  return highlighterPromise;
}

/** Shiki-highlighted code. Falls back to plain <pre> until the highlighter loads. */
export function CodeBlock({
  code,
  lang,
  startLine = 1,
  highlightLines,
  className = "",
}: {
  code: string;
  lang: string;
  startLine?: number;
  highlightLines?: [number, number];
  className?: string;
}) {
  const [html, setHtml] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    getHighlighter()
      .then((h) => {
        const language = LANGS.includes(lang) ? lang : "text";
        const out = h.codeToHtml(code, {
          lang: language,
          theme: "github-dark-default",
          transformers: [
            {
              line(node, line) {
                const n = startLine + line - 1;
                node.properties["data-line"] = String(n);
                if (highlightLines && n >= highlightLines[0] && n <= highlightLines[1]) {
                  this.addClassToHast(node, "qp-hl");
                }
              },
            },
          ],
        });
        if (alive) setHtml(out);
      })
      .catch(() => {
        /* keep plain fallback */
      });
    return () => {
      alive = false;
    };
  }, [code, lang, startLine, highlightLines]);

  return (
    <div className={`qp-code overflow-x-auto font-mono text-[13px] leading-6 ${className}`}>
      {html ? (
        <div dangerouslySetInnerHTML={{ __html: html }} />
      ) : (
        <pre className="px-4 py-3 text-vellum/80">
          <code>{code}</code>
        </pre>
      )}
    </div>
  );
}
