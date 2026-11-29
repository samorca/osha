import {
  Outlet,
  useLocation,
} from "react-router-dom";
import {
  useEffect,
} from "react";

import { Footer } from "../../../components/landing/Footer";
import { LandingHeader } from "../../../components/landing/LandingHeader";

import "./PublicSiteLayout.css";
import "../../app/landing.css";

export default function PublicSiteLayout() {
  const location = useLocation();

  useEffect(() => {
    if (!location.hash) {
      return;
    }

    const frame = window.requestAnimationFrame(() => {
      document
        .getElementById(decodeURIComponent(location.hash.slice(1)))
        ?.scrollIntoView();
    });

    return () => {
      window.cancelAnimationFrame(frame);
    };
  }, [location.hash, location.pathname]);

  return (
    <div className="public-site">
      <LandingHeader />
      <Outlet />
      <Footer />
    </div>
  );
}
