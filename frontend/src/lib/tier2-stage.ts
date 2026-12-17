// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
/** What Tier 2a and 2b are called, and how proven each one is (engine tier2.py TIER2_STAGES). */

export const TIER2A_LABEL = "Tier 2a · config (preview)";
export const TIER2B_LABEL = "Tier 2b · in-repo (beta)";

export const TIER2_FEEDBACK_URL =
  "https://github.com/Abbas-coding/quantumpatch/issues/new?template=tier2_feedback.yml";

export const STAGE_NOTES = {
  tier2a: "Preview: a rule-based change, not written by AI. Covers nginx, Go and OpenSSL settings so far.",
  tier2b: "Beta: an AI wrote this change. It passed the checks, but review it as carefully as a colleague’s code.",
};
