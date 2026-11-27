import {
  cloneElement,
  isValidElement,
  useId,
  useState,
} from "react";

import type {
  FocusEvent,
  MouseEvent,
  ReactElement,
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Tooltip
   ========================================================= */

export type TooltipPlacement =
  | "top"
  | "right"
  | "bottom"
  | "left";

export interface TooltipProps {
  content: ReactNode;

  children: ReactElement;

  placement?: TooltipPlacement;

  disabled?: boolean;

  delay?: number;

  className?: string;
}


/* =========================================================
   Tooltip
   ========================================================= */

export function Tooltip({
  content,
  children,
  placement = "top",
  disabled = false,
  delay = 250,
  className,
}: TooltipProps) {
  const tooltipId = useId();

  const [visible, setVisible] =
    useState(false);

  const [timer, setTimer] =
    useState<ReturnType<typeof setTimeout> | null>(
      null,
    );


  /* -------------------------------------------------------
     Visibility
     ------------------------------------------------------- */

  function clearTimer() {
    if (timer) {
      clearTimeout(timer);
      setTimer(null);
    }
  }


  function showTooltip() {
    if (disabled) {
      return;
    }

    clearTimer();

    const nextTimer = setTimeout(() => {
      setVisible(true);
    }, delay);

    setTimer(nextTimer);
  }


  function hideTooltip() {
    clearTimer();

    setVisible(false);
  }


  /* -------------------------------------------------------
     Child Validation
     ------------------------------------------------------- */

  if (!isValidElement(children)) {
    return null;
  }


  /* -------------------------------------------------------
     Preserve Child Handlers
     ------------------------------------------------------- */

  const child =
    children as ReactElement<{
      onMouseEnter?: (
        event: MouseEvent<HTMLElement>,
      ) => void;

      onMouseLeave?: (
        event: MouseEvent<HTMLElement>,
      ) => void;

      onFocus?: (
        event: FocusEvent<HTMLElement>,
      ) => void;

      onBlur?: (
        event: FocusEvent<HTMLElement>,
      ) => void;

      "aria-describedby"?: string;
    }>;


  const trigger = cloneElement(child, {
    "aria-describedby":
      visible
        ? tooltipId
        : child.props["aria-describedby"],

    onMouseEnter: (
      event: MouseEvent<HTMLElement>,
    ) => {
      child.props.onMouseEnter?.(event);

      showTooltip();
    },

    onMouseLeave: (
      event: MouseEvent<HTMLElement>,
    ) => {
      child.props.onMouseLeave?.(event);

      hideTooltip();
    },

    onFocus: (
      event: FocusEvent<HTMLElement>,
    ) => {
      child.props.onFocus?.(event);

      showTooltip();
    },

    onBlur: (
      event: FocusEvent<HTMLElement>,
    ) => {
      child.props.onBlur?.(event);

      hideTooltip();
    },
  });


  /* -------------------------------------------------------
     Classes
     ------------------------------------------------------- */

  const classes = [
    "ui-tooltip",
    `ui-tooltip--${placement}`,
  ];

  if (visible) {
    classes.push("ui-tooltip--visible");
  }

  if (className) {
    classes.push(className);
  }


  /* -------------------------------------------------------
     Render
     ------------------------------------------------------- */

  return (
    <span className="ui-tooltip__wrapper">
      {trigger}

      {!disabled && (
        <span
          id={tooltipId}
          role="tooltip"
          className={classes.join(" ")}
          aria-hidden={!visible}
        >
          <span className="ui-tooltip__content">
            {content}
          </span>

          <span
            className="ui-tooltip__arrow"
            aria-hidden="true"
          />
        </span>
      )}
    </span>
  );
}


export default Tooltip;
