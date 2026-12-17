// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
import { useContext } from "react";
import { CurrentSession } from "@/components/auth/SessionGate";
import { USE_MOCK } from "@/lib/api";

// Visibility only. The API enforces each permission.
export function useWorkspaceAccess() {
  const session = useContext(CurrentSession);
  const role = session?.active_org?.role;
  const owner = USE_MOCK || role === "owner";
  const manage = owner || role === "admin";
  // Plans set server-paid AI budgets and quotas: only the server's administrator picks them.
  const planAdmin = USE_MOCK || session?.auth_method === "dev" || Boolean(session?.user?.is_instance_admin);
  return { owner, manage, run: manage || role === "developer", planAdmin };
}
