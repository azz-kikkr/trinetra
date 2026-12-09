import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import Flyout from "./glance/Flyout";
import Hud from "./glance/Hud";
import "./styles.css";
import { installDiagnostics } from "./diag";

try {
  installDiagnostics();
} catch {
  /* diagnostics are optional */
}

// One bundle, several windows: the Glance flyout (and pinned widget) and HUD windows load
// index.html#/flyout[?pinned=1] and index.html#/hud.
const route = window.location.hash;
const Root = route.startsWith("#/flyout") ? Flyout : route.startsWith("#/hud") ? Hud : App;

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
);
