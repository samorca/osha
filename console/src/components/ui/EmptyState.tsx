import {
  Inbox,
} from "lucide-react";

import type {
  HTMLAttributes,
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Empty State
   ========================================================= */

export type EmptyStateSize =
  | "sm"
  | "md"
  | "lg";

export interface EmptyStateProps
  extends Omit<HTMLAttributes<HTMLDivElement>, "title"> {
  title: ReactNode;

  description?: ReactNode;

  icon?: ReactNode;

  primaryAction?: ReactNode;

  secondaryAction?: ReactNode;

  size?: EmptyStateSize;

  bordered?: boolean;

  compact?: boolean;
}


/* =========================================================
   EmptyState
   ========================================================= */

export function EmptyState({
  title,
  description,
  icon,
  primaryAction,
  secondaryAction,
  size = "md",
  bordered = false,
  compact = false,
  className,
  ...props
}: EmptyStateProps) {
  const classes = [
    "ui-empty-state",
    `ui-empty-state--${size}`,
  ];

  if (bordered) {
    classes.push(
      "ui-empty-state--bordered",
    );
  }

  if (compact) {
    classes.push(
      "ui-empty-state--compact",
    );
  }

  if (className) {
    classes.push(className);
  }


  const emptyStateIcon =
    icon ?? (
      <Inbox
        size={24}
        strokeWidth={1.6}
      />
    );


  const hasActions =
    Boolean(primaryAction) ||
    Boolean(secondaryAction);


  return (
    <div
      className={classes.join(" ")}
      {...props}
    >
      <div
        className="ui-empty-state__icon"
        aria-hidden="true"
      >
        {emptyStateIcon}
      </div>

      <div className="ui-empty-state__content">
        <h3 className="ui-empty-state__title">
          {title}
        </h3>

        {description && (
          <div className="ui-empty-state__description">
            {description}
          </div>
        )}
      </div>

      {hasActions && (
        <div className="ui-empty-state__actions">
          {secondaryAction}

          {primaryAction}
        </div>
      )}
    </div>
  );
}


export default EmptyState;
