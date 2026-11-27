import type {
  ReactNode,
} from "react";

import Breadcrumbs from "@/components/layout/Breadcrumbs";


/* =========================================================
   OSHA Console
   Page Header
   ========================================================= */

export interface PageHeaderProps {
  title: string;

  description?: string;

  eyebrow?: string;

  status?: ReactNode;

  metadata?: ReactNode;

  actions?: ReactNode;

  showBreadcrumbs?: boolean;
}


/* =========================================================
   PageHeader
   ========================================================= */

export function PageHeader({
  title,
  description,
  eyebrow,
  status,
  metadata,
  actions,
  showBreadcrumbs = true,
}: PageHeaderProps) {
  return (
    <header className="page-header">

      {/* ---------------------------------------------------
          Breadcrumb Navigation
          --------------------------------------------------- */}

      {showBreadcrumbs && (
        <div className="page-header__breadcrumbs">
          <Breadcrumbs />
        </div>
      )}


      {/* ---------------------------------------------------
          Main Header
          --------------------------------------------------- */}

      <div className="page-header__main">

        <div className="page-header__content">

          {eyebrow && (
            <div className="page-header__eyebrow">
              {eyebrow}
            </div>
          )}

          <div className="page-header__title-row">

            <h1 className="page-header__title">
              {title}
            </h1>

            {status && (
              <div className="page-header__status">
                {status}
              </div>
            )}

          </div>

          {description && (
            <p className="page-header__description">
              {description}
            </p>
          )}

          {metadata && (
            <div className="page-header__metadata">
              {metadata}
            </div>
          )}

        </div>


        {/* -------------------------------------------------
            Page Actions
            ------------------------------------------------- */}

        {actions && (
          <div className="page-header__actions">
            {actions}
          </div>
        )}

      </div>

    </header>
  );
}


export default PageHeader;
