// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
import { STAGE_NOTES, TIER2_FEEDBACK_URL } from "@/lib/tier2-stage";

/** Says how proven this kind of change is, next to the change itself, with a way to report back. */
export function StageNote({ kind }: { kind: keyof typeof STAGE_NOTES }) {
  return (
    <p className="text-xs text-brass">
      {STAGE_NOTES[kind]}{" "}
      <a href={TIER2_FEEDBACK_URL} target="_blank" rel="noopener noreferrer" className="underline hover:no-underline">
        Give feedback
      </a>
    </p>
  );
}
