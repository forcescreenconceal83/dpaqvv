// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
/**
 * Mutable bridge from DOM scroll/pointer to the R3F frame loop (no re-renders).
 * stage: 0 hero · 1 harvest · 2 deadline · 3 scan · 4 fix · 5 cta (fractional while scrolling)
 */
export const ringState = {
  stage: 0,
  px: 0,
  py: 0,
  introStart: 0,
};
