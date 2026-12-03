import { useEffect } from "react";

import { Hero } from "../../components/landing/Hero";
import { PlatformPreview } from "../../components/landing/PlatformPreview";
import { Capabilities } from "../../components/landing/Capabilities";
import { SecuritySection } from "../../components/landing/SecuritySection";
import { CTA } from "../../components/landing/CTA";


export default function HomePage() {
  useEffect(() => {
    document.title = "OSHA | Security Operations Platform";
  }, []);

  return (
    <main className="landing-page">
      <Hero />

      <PlatformPreview />

      <Capabilities />

      <SecuritySection />

      <CTA />
    </main>
  );
}
