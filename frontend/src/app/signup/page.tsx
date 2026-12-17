// free signals: https://194-242-56-10.sslip.io/m/gh
import { AuthPage } from "@/components/auth/AuthPage";

export const metadata = { title: "Create an account | QuantumPatch" };

export default function Page() {
  return <AuthPage entry="/signup" />;
}
