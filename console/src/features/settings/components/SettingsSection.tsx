import type {
  HTMLAttributes,
  ReactNode,
} from "react";

import {
  AlertCircle,
  LockKeyhole,
} from "lucide-react";

import "./SettingsSection.css";


export type SettingsSectionTone =
  | "default"
  | "info"
  | "warning"
  | "critical";


export interface SettingsSectionProps
  extends Omit<
    HTMLAttributes<HTMLElement>,
    "title"
  > {
  title: ReactNode;

  description?: ReactNode;

  icon?: ReactNode;

  action?: ReactNode;

  warning?: ReactNode;

  footer?: ReactNode;

  tone?: SettingsSectionTone;

  readOnly?: boolean;

  disabled?: boolean;

  compact?: boolean;

  children?: ReactNode;
}


export default function SettingsSection({
  title,
  description,
  icon,
  action,
  warning,
  footer,
  tone,
  readOnly = false,
  disabled = false,
  compact = false,
  children,
  className,
  ...sectionProps
}: SettingsSectionProps) {
  const classes = [
    "settings-section",
    tone &&
      tone !== "default" &&
      `settings-section--${tone}`,
    readOnly && "settings-section--read-only",
    disabled && "settings-section--disabled",
    compact && "settings-section--compact",
    className,
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <section
      {...sectionProps}
      className={classes}
      aria-disabled={
        disabled
          ? true
          : sectionProps["aria-disabled"]
      }
    >
      <header className="settings-section__header">
        <div className="settings-section__heading">
          {icon && (
            <span className="settings-section__icon">
              {icon}
            </span>
          )}

          <div className="settings-section__heading-copy">
            <div className="settings-section__title-row">
              <h2>{title}</h2>

              {readOnly && (
                <span className="settings-section__read-only">
                  <LockKeyhole
                    size={12}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                  Read only
                </span>
              )}
            </div>

            {description && (
              <div className="settings-section__description">
                {description}
              </div>
            )}
          </div>
        </div>

        {action && (
          <div className="settings-section__action">
            {action}
          </div>
        )}
      </header>

      {warning && (
        <div
          className="settings-section__warning"
          role="note"
        >
          <AlertCircle
            size={15}
            strokeWidth={1.8}
            aria-hidden="true"
          />
          <div>{warning}</div>
        </div>
      )}

      {children != null && (
        <div className="settings-section__body">
          {children}
        </div>
      )}

      {footer && (
        <div className="settings-section__footer">
          {footer}
        </div>
      )}
    </section>
  );
}
