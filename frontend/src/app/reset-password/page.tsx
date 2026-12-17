// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
import { EmailLink } from "@/components/auth/EmailLink";

export const metadata = { title: "Reset password | QuantumPatch" };

export default function Page() {
  return <EmailLink purpose="reset" />;
}
