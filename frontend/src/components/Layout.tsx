import { Outlet } from "react-router-dom";

import Topbar from "./Topbar";

export default function Layout() {
  return (
    <div className="min-h-screen">
      <a className="skip" href="#main">
        Skip to content
      </a>
      <Topbar />
      <main id="main" className="shell py-8 lg:py-10">
        <Outlet />
      </main>
      <footer className="site-footer">
        <div className="shell">
          <p>
            CutoverProof Phase 7. All analysis is local and model-scoped. A safe
            result means no supported attack path remains under the documented IAM
            subset, not that a live AWS account is proven secure.
          </p>
        </div>
      </footer>
    </div>
  );
}