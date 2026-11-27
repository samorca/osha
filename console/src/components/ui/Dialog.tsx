import {
  AlertTriangle,
  CheckCircle2,
  Info,
  ShieldAlert,
} from "lucide-react";

import Button from "@/components/ui/Button";
import Modal from "@/components/ui/Modal";

import type {
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Dialog
   ========================================================= */

export type DialogVariant =
  | "default"
  | "info"
  | "success"
  | "warning"
  | "danger";

export interface DialogProps {
  open: boolean;

  title: ReactNode;

  description?: ReactNode;

  children?: ReactNode;

  variant?: DialogVariant;

  icon?: ReactNode;

  confirmLabel?: ReactNode;

  cancelLabel?: ReactNode;

  confirmLoading?: boolean;

  confirmDisabled?: boolean;

  cancelDisabled?: boolean;

  closeOnBackdrop?: boolean;

  closeOnEscape?: boolean;

  showCancel?: boolean;

  onConfirm?: () => void;

  onCancel: () => void;

  footer?: ReactNode;
}


/* =========================================================
   Variant Icon
   ========================================================= */

function getVariantIcon(
  variant: DialogVariant,
): ReactNode {
  switch (variant) {
    case "success":
      return (
        <CheckCircle2
          size={22}
          strokeWidth={1.8}
        />
      );

    case "warning":
      return (
        <AlertTriangle
          size={22}
          strokeWidth={1.8}
        />
      );

    case "danger":
      return (
        <ShieldAlert
          size={22}
          strokeWidth={1.8}
        />
      );

    case "info":
    case "default":
    default:
      return (
        <Info
          size={22}
          strokeWidth={1.8}
        />
      );
  }
}


/* =========================================================
   Dialog
   ========================================================= */

export function Dialog({
  open,
  title,
  description,
  children,
  variant = "default",
  icon,
  confirmLabel = "Continue",
  cancelLabel = "Cancel",
  confirmLoading = false,
  confirmDisabled = false,
  cancelDisabled = false,
  closeOnBackdrop = false,
  closeOnEscape = true,
  showCancel = true,
  onConfirm,
  onCancel,
  footer,
}: DialogProps) {
  const dialogIcon =
    icon ?? getVariantIcon(variant);


  const confirmVariant =
    variant === "danger"
      ? "danger"
      : variant === "success"
        ? "success"
        : "primary";


  const defaultFooter = (
    <>
      {showCancel && (
        <Button
          variant="ghost"
          onClick={onCancel}
          disabled={
            cancelDisabled ||
            confirmLoading
          }
        >
          {cancelLabel}
        </Button>
      )}

      {onConfirm && (
        <Button
          variant={confirmVariant}
          onClick={onConfirm}
          loading={confirmLoading}
          disabled={confirmDisabled}
        >
          {confirmLabel}
        </Button>
      )}
    </>
  );


  return (
    <Modal
      open={open}
      title={title}
      description={description}
      size="sm"
      closeOnBackdrop={closeOnBackdrop}
      closeOnEscape={
        closeOnEscape &&
        !confirmLoading
      }
      showCloseButton={!confirmLoading}
      onClose={onCancel}
      className={[
        "ui-dialog",
        `ui-dialog--${variant}`,
      ].join(" ")}
      footer={
        footer ?? defaultFooter
      }
    >
      <div className="ui-dialog__body">
        <div
          className="ui-dialog__icon"
          aria-hidden="true"
        >
          {dialogIcon}
        </div>

        {children && (
          <div className="ui-dialog__content">
            {children}
          </div>
        )}
      </div>
    </Modal>
  );
}


export default Dialog;
