import { Capabilities } from "../../../components/landing/Capabilities";
import { CTA } from "../../../components/landing/CTA";

export default function SolutionsPage() {
  return (
    <main className="landing-page">
      <Capabilities view="solutions" />
      <CTA />
    </main>
  );
}
