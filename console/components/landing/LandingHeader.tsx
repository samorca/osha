"use client";

import Link from "./Link";
import { useEffect, useState } from "react";


const navigation = [
  {
    label: "Product",
    href: "/product",
  },
  {
    label: "Solutions",
    href: "/solutions",
  },
  {
    label: "Platform",
    href: "/app",
  },
  {
    label: "Security",
    href: "/security",
  },
  {
    label: "Preview",
    href: "/preview",
  },
  {
    label: "Docs",
    href: "/docs",
  },
] as const;


export function LandingHeader() {
  const [mobileOpen, setMobileOpen] = useState(false);


  useEffect(() => {
    if (!mobileOpen) {
      return;
    }

    const previousOverflow = document.body.style.overflow;

    document.body.style.overflow = "hidden";

    return () => {
      document.body.style.overflow = previousOverflow;
    };
  }, [mobileOpen]);


  useEffect(() => {
    const handleEscape = (
      event: KeyboardEvent
    ) => {
      if (event.key === "Escape") {
        setMobileOpen(false);
      }
    };

    window.addEventListener(
      "keydown",
      handleEscape
    );

    return () => {
      window.removeEventListener(
        "keydown",
        handleEscape
      );
    };
  }, []);


  const closeMobileMenu = () => {
    setMobileOpen(false);
  };


  return (
    <header className="landing-header">
      <div className="landing-header-inner">
        <Link
          aria-label="OSHA home"
          className="landing-brand"
          href="/"
          onClick={closeMobileMenu}
        >
          <span
            aria-hidden="true"
            className="landing-brand-mark"
          >
            O
          </span>

          <span className="landing-brand-copy">
            <strong>OSHA</strong>

            <small>
              Security Platform
            </small>
          </span>
        </Link>


        <nav
          aria-label="Primary navigation"
          className="landing-navigation"
        >
          {navigation.map(
            ({
              label,
              href,
            }) => (
              <Link
                href={href}
                key={href}
              >
                {label}
              </Link>
            )
          )}
        </nav>


        <div className="landing-header-actions">
          <Link
            className="landing-sign-in"
            href="/login"
          >
            Sign in
          </Link>

          <Link
            className="landing-get-started"
            href="/signup"
          >
            <span>
              Get started
            </span>

            <span
              aria-hidden="true"
              className="landing-button-arrow"
            >
              →
            </span>
          </Link>

          <button
            aria-controls="landing-mobile-menu"
            aria-expanded={mobileOpen}
            aria-label={
              mobileOpen
                ? "Close navigation menu"
                : "Open navigation menu"
            }
            className={
              [
                "landing-menu-button",
                mobileOpen
                  ? "is-open"
                  : "",
              ]
                .filter(Boolean)
                .join(" ")
            }
            onClick={() => {
              setMobileOpen(
                (current) => !current
              );
            }}
            type="button"
          >
            <span />
            <span />
            <span />
          </button>
        </div>
      </div>


      <div
        aria-hidden={!mobileOpen}
        className={
          [
            "landing-mobile-overlay",
            mobileOpen
              ? "is-open"
              : "",
          ]
            .filter(Boolean)
            .join(" ")
        }
        onClick={closeMobileMenu}
      />


      <div
        className={
          [
            "landing-mobile-menu",
            mobileOpen
              ? "is-open"
              : "",
          ]
            .filter(Boolean)
            .join(" ")
        }
        id="landing-mobile-menu"
      >
        <nav
          aria-label="Mobile navigation"
          className="landing-mobile-navigation"
        >
          {navigation.map(
            ({
              label,
              href,
            }) => (
              <Link
                href={href}
                key={href}
                onClick={
                  closeMobileMenu
                }
              >
                <span>
                  {label}
                </span>

                <span
                  aria-hidden="true"
                >
                  →
                </span>
              </Link>
            )
          )}
        </nav>


        <div className="landing-mobile-actions">
          <Link
            className="landing-mobile-sign-in"
            href="/login"
            onClick={closeMobileMenu}
          >
            Sign in
          </Link>

          <Link
            className="landing-mobile-get-started"
            href="/signup"
            onClick={closeMobileMenu}
          >
            Get started

            <span aria-hidden="true">
              →
            </span>
          </Link>
        </div>


        <div className="landing-mobile-meta">
          <span>
            Security operations,
            unified.
          </span>

          <div>
            <Link
              href="/docs/installation"
              onClick={closeMobileMenu}
            >
              Installation
            </Link>

            <Link
              href="/#security"
              onClick={closeMobileMenu}
            >
              Security
            </Link>
          </div>
        </div>
      </div>
    </header>
  );
}
