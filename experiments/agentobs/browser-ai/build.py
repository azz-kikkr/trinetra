"""Build dist/chromium (MV3) and dist/firefox (MV2: Firefox grants MV2 host permissions at load, MV3 does not)."""
import json, shutil
from pathlib import Path
here = Path(__file__).parent
mv3 = json.loads((here / "manifest.json").read_text(encoding="utf-8"))
for name in ("chromium", "firefox"):
    d = here / "dist" / name
    shutil.rmtree(d, ignore_errors=True); d.mkdir(parents=True)
    for f in ("classify.js", "background.js"):
        shutil.copy2(here / f, d / f)
    m = dict(mv3)
    if name == "chromium":
        m["background"] = {"service_worker": "background.js"}; m.pop("browser_specific_settings")
    else:
        m["manifest_version"] = 2
        m["permissions"] = mv3["permissions"] + mv3["host_permissions"]; m.pop("host_permissions")
        m["background"] = {"scripts": ["classify.js", "background.js"], "persistent": True}  # keeps in-flight answer timings across long streams
    (d / "manifest.json").write_text(json.dumps(m, indent=2), encoding="utf-8")
    print(d)
