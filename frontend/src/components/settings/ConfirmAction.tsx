// free signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { AlertDialog } from "radix-ui";

export function ConfirmAction({ label, title, description, pending, onConfirm }: {
  label: string;
  title: string;
  description: string;
  pending: boolean;
  onConfirm: () => void;
}) {
  return (
    <AlertDialog.Root>
      <AlertDialog.Trigger disabled={pending}
        className="rounded-md border border-abyss-3 px-3 py-2 text-sm font-medium text-breach hover:border-breach disabled:opacity-50">
        {label}
      </AlertDialog.Trigger>
      <AlertDialog.Portal>
        <AlertDialog.Overlay className="fixed inset-0 z-50 bg-black/70" />
        <AlertDialog.Content className="fixed top-1/2 left-1/2 z-50 w-[min(92vw,26rem)] -translate-1/2 rounded-lg border border-abyss-3 bg-abyss-2 p-6">
          <AlertDialog.Title className="text-xl font-semibold">{title}</AlertDialog.Title>
          <AlertDialog.Description className="mt-2 break-words text-sm text-mist">{description}</AlertDialog.Description>
          <div className="mt-6 flex flex-wrap justify-end gap-3 text-sm font-medium">
            <AlertDialog.Cancel className="px-3 py-2">Cancel</AlertDialog.Cancel>
            <AlertDialog.Action className="rounded-md bg-breach px-3 py-2 text-abyss" onClick={onConfirm}>
              {label}
            </AlertDialog.Action>
          </div>
        </AlertDialog.Content>
      </AlertDialog.Portal>
    </AlertDialog.Root>
  );
}
