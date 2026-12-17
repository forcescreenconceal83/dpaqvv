"use client";

import { useMemo } from "react";
import { html as diffToHtml } from "diff2html";
import { ColorSchemeType } from "diff2html/lib/types";
import "diff2html/bundles/css/diff2html.min.css";

/** Side-by-side unified diff (difflib.unified_diff output) rendered by diff2html. */
export function DiffView({ diff, layout = "side-by-side" }: { diff: string; layout?: "side-by-side" | "line-by-line" }) {
  const markup = useMemo(() => {
    if (!diff.trim()) return "";
    try {
      return diffToHtml(diff, {
        outputFormat: layout,
        drawFileList: false,
        matching: "lines",
        colorScheme: ColorSchemeType.DARK,
      });
    } catch {
      return "";
    }
  }, [diff, layout]);

  if (!markup) {
    return (
      <pre className="overflow-x-auto rounded border border-abyss-3 bg-abyss px-4 py-3 font-mono text-xs text-mist">
        {diff || "No patch for this finding."}
      </pre>
    );
  }
  return <div className="qp-diff" dangerouslySetInnerHTML={{ __html: markup }} />;
}
