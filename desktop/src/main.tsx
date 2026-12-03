import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import Flyout from "./glance/Flyout";
import Hud from "./glance/Hud";
import "./styles.css";

// One bundle, several windows: the Glance flyout and HUD windows load index.html#/flyout and #/hud.
const route = window.location.hash;
const Root = route === "#/flyout" ? Flyout : route === "#/hud" ? Hud : App;

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
);
