import {
  cloneElement,
  isValidElement,
  useId,
} from "react";

import type {
  HTMLAttributes,
  ReactElement,
  ReactNode,
} from "react";

import {
  AlertCircle,
  LockKeyhole,
} from "lucide-react";

import "./SettingsField.css";


/* =========================================================
   OSHA Console
   Settings Field
   ========================================================= */

export type SettingsFieldLayout =
  | "stacked"
  | "inline";


export interface SettingsFieldProps
  extends Omit<
    HTMLAttributes<HTMLDivElement>,
    "children"
  > {
  label: ReactNode;

  children: ReactNode;

  description?: ReactNode;

  error?: ReactNode;

  hint?: ReactNode;

  required?: boolean;

  readOnly?: boolean;

  disabled?: boolean;

  layout?: SettingsFieldLayout;

  htmlFor?: string;

  className?: string;
}


/* =========================================================
   Child Accessibility
   ========================================================= */

interface AccessibleChildProps {
  id?: string;

  "aria-describedby"?: string;

  "aria-invalid"?:
    | boolean
    | "true"
    | "false"
    | "grammar"
    | "spelling";

  "aria-required"?: boolean;
}


function enhanceChild(
  child: ReactNode,
  fieldId: string,
  describedBy?: string,
  error?: ReactNode,
  required?: boolean,
): ReactNode {
  if (!isValidElement(child)) {
    return child;
  }


  const element =
    child as ReactElement<AccessibleChildProps>;

  const childProps =
    element.props;

  const existingDescription =
    childProps[
      "aria-describedby"
    ];

  const mergedDescription = [
    existingDescription,
    describedBy,
  ]
    .filter(Boolean)
    .join(" ") ||
    undefined;


  return cloneElement(
    element,
    {
      id:
        childProps.id ??
        fieldId,

      "aria-describedby":
        mergedDescription,

      "aria-invalid":
        error
          ? true
          : childProps[
              "aria-invalid"
            ],

      "aria-required":
        required
          ? true
          : childProps[
              "aria-required"
            ],
    },
  );
}


/* =========================================================
   SettingsField
   ========================================================= */

export function SettingsField({
  label,
  children,
  description,
  error,
  hint,
  required = false,
  readOnly = false,
  disabled = false,
  layout = "stacked",
  htmlFor,
  className,
  ...fieldProps
}: SettingsFieldProps) {
  const generatedId =
    useId();

  const fieldId =
    htmlFor ??
    `settings-field-${generatedId}`;

  const descriptionId =
    description
      ? `${fieldId}-description`
      : undefined;

  const hintId =
    hint
      ? `${fieldId}-hint`
      : undefined;

  const errorId =
    error
      ? `${fieldId}-error`
      : undefined;


  const describedBy = [
    descriptionId,
    hintId,
    errorId,
  ]
    .filter(Boolean)
    .join(" ") ||
    undefined;


  const classes = [
    "settings-field",
    `settings-field--${layout}`,
  ];

  if (error) {
    classes.push(
      "settings-field--error",
    );
  }

  if (readOnly) {
    classes.push(
      "settings-field--read-only",
    );
  }

  if (disabled) {
    classes.push(
      "settings-field--disabled",
    );
  }

  if (className) {
    classes.push(
      className,
    );
  }


  const control =
    enhanceChild(
      children,
      fieldId,
      describedBy,
      error,
      required,
    );


  return (
    <div
      {...fieldProps}
      className={classes.join(" ")}
      aria-disabled={
        disabled
          ? true
          : undefined
      }
    >
      {/* =================================================
          Label / Description
          ================================================= */}

      <div className="settings-field__heading">
        <label
          className="settings-field__label"
          htmlFor={fieldId}
        >
          <span>
            {label}
          </span>

          {required && (
            <>
              <span
                className="settings-field__required"
                aria-hidden="true"
              >
                *
              </span>

              <span className="settings-field__sr-only">
                Required
              </span>
            </>
          )}
        </label>


        {readOnly && (
          <span className="settings-field__read-only">
            <LockKeyhole
              size={11}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            Read only
          </span>
        )}


        {description && (
          <div
            id={descriptionId}
            className="settings-field__description"
          >
            {description}
          </div>
        )}
      </div>


      {/* =================================================
          Control
          ================================================= */}

      <div className="settings-field__control">
        {control}


        {/* ===============================================
            Hint
            =============================================== */}

        {hint && (
          <div
            id={hintId}
            className="settings-field__hint"
          >
            {hint}
          </div>
        )}


        {/* ===============================================
            Error
            =============================================== */}

        {error && (
          <div
            id={errorId}
            className="settings-field__error"
            role="alert"
          >
            <AlertCircle
              size={13}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <span>
              {error}
            </span>
          </div>
        )}
      </div>
    </div>
  );
}


export default SettingsField;
