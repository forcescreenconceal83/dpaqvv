import { AuthPage } from "@/components/auth/AuthPage";

export const metadata = { title: "Sign in | QuantumPatch" };

export default function Page() {
  return <AuthPage entry="/login" />;
}
