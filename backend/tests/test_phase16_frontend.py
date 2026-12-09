"""Phase 16 automated verification suite for the Next.js 15 Enterprise Frontend."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIR = PROJECT_ROOT / "frontend"
SRC_DIR = FRONTEND_DIR / "src"

EXPECTED_ROUTES = [
    "src/app/page.tsx",
    "src/app/login/page.tsx",
    "src/app/register/page.tsx",
    "src/app/organization/page.tsx",
    "src/app/dashboard/page.tsx",
    "src/app/users/page.tsx",
    "src/app/roles/page.tsx",
    "src/app/documents/page.tsx",
    "src/app/assistant/page.tsx",
    "src/app/history/page.tsx",
    "src/app/security/page.tsx",
    "src/app/audit-logs/page.tsx",
    "src/app/analytics/page.tsx",
    "src/app/settings/page.tsx",
]

EXPECTED_CORE_FILES = [
    "package.json",
    "next.config.ts",
    "tsconfig.json",
    "postcss.config.mjs",
    "tailwind.config.ts",
    "src/app/layout.tsx",
    "src/app/globals.css",
    "src/types/api.ts",
    "src/lib/api-client.ts",
    "src/components/providers/ThemeProvider.tsx",
    "src/components/providers/AuthProvider.tsx",
    "src/components/layout/AppShell.tsx",
    "src/components/ui/StateViews.tsx",
]

SEEDED_PERMISSION_CODES = {
    "org:manage",
    "user:read",
    "user:manage",
    "role:read",
    "role:manage",
    "doc:read",
    "doc:upload",
    "doc:update",
    "doc:delete",
    "chat:query",
    "audit:read",
    "security:read",
    "analytics:read",
}


class Phase16FrontendVerificationTests(unittest.TestCase):
    """Validates Phase 16 frontend completeness, security invariants, RBAC parity, and UI rules."""

    def _all_ts_files(self) -> list[Path]:
        return sorted(
            [
                *SRC_DIR.rglob("*.ts"),
                *SRC_DIR.rglob("*.tsx"),
            ]
        )

    def test_all_13_enterprise_pages_and_core_files_exist(self) -> None:
        for rel_path in [*EXPECTED_CORE_FILES, *EXPECTED_ROUTES]:
            full_path = FRONTEND_DIR / rel_path
            self.assertTrue(full_path.is_file(), f"Missing required frontend file: {rel_path}")
            self.assertGreater(
                full_path.stat().st_size, 50, f"Frontend file appears empty: {rel_path}"
            )

    def test_json_configs_are_valid_and_dependencies_present(self) -> None:
        pkg = json.loads((FRONTEND_DIR / "package.json").read_text(encoding="utf-8"))
        tsconfig = json.loads((FRONTEND_DIR / "tsconfig.json").read_text(encoding="utf-8"))

        deps = pkg.get("dependencies", {})
        for required_dep in ("next", "react", "react-dom", "recharts", "lucide-react"):
            self.assertIn(required_dep, deps, f"Missing dependency in package.json: {required_dep}")

        self.assertIn("compilerOptions", tsconfig)
        self.assertIn("@/*", tsconfig["compilerOptions"].get("paths", {}))

    def test_security_invariants_xss_tokens_and_sandboxed_pdf_preview(self) -> None:
        for ts_file in self._all_ts_files():
            text = ts_file.read_text(encoding="utf-8")
            rel = ts_file.relative_to(FRONTEND_DIR)
            self.assertNotIn("dangerouslySetInnerHTML", text, f"XSS sink found in {rel}")
            self.assertNotIn("eval(", text, f"eval() found in {rel}")
            self.assertNotIn("new Function(", text, f"new Function() found in {rel}")
            self.assertNotRegex(
                text,
                r"localStorage\.setItem\([^)]*(access_token|refresh_token)",
                f"JWT token stored in localStorage in {rel}",
            )

        docs_page = (FRONTEND_DIR / "src/app/documents/page.tsx").read_text(encoding="utf-8")
        self.assertIn('sandbox=""', docs_page, "PDF preview iframe must enforce sandbox=\"\"")

    def test_light_dark_theme_and_design_discipline(self) -> None:
        tailwind_cfg = (FRONTEND_DIR / "tailwind.config.ts").read_text(encoding="utf-8")
        self.assertRegex(tailwind_cfg, r'darkMode:\s*["\']class["\']')

        layout_tsx = (FRONTEND_DIR / "src/app/layout.tsx").read_text(encoding="utf-8")
        self.assertIn("Plus_Jakarta_Sans", layout_tsx)
        self.assertIn("DM_Sans", layout_tsx)
        self.assertIn("JetBrains_Mono", layout_tsx)
        self.assertIn("ThemeProvider", layout_tsx)
        self.assertIn("AuthProvider", layout_tsx)

        for ts_file in self._all_ts_files():
            text = ts_file.read_text(encoding="utf-8")
            rel = ts_file.relative_to(FRONTEND_DIR)
            self.assertNotIn("border-l-4", text, f"Disallowed border-l-4 callout found in {rel}")
            self.assertNotIn("animate-ping", text, f"Decorative animate-ping found in {rel}")
            self.assertNotRegex(
                text,
                r"\b(MOCK_DATA|DUMMY_DATA|FAKE_METRICS)\b",
                f"Hardcoded mock dataset identifier found in {rel}",
            )

    def test_appshell_and_pages_use_only_seeded_rbac_permission_codes(self) -> None:
        perm_pattern = re.compile(r'(?:permission:\s*|hasPermission\()["\']([a-z]+:[a-z]+)["\']')
        found_codes: set[str] = set()
        for ts_file in self._all_ts_files():
            text = ts_file.read_text(encoding="utf-8")
            for match in perm_pattern.finditer(text):
                code = match.group(1)
                found_codes.add(code)
                self.assertIn(
                    code,
                    SEEDED_PERMISSION_CODES,
                    f"Frontend references unseeded RBAC permission '{code}' in {ts_file.name}",
                )
        self.assertGreaterEqual(
            len(found_codes), 8, "Expected frontend to enforce multiple seeded RBAC permissions"
        )

    def test_next_config_proxies_backend_api_v1_prefix(self) -> None:
        next_cfg = (FRONTEND_DIR / "next.config.ts").read_text(encoding="utf-8")
        self.assertIn("/api/v1/:path*", next_cfg)
        self.assertIn("BACKEND_INTERNAL_URL", next_cfg)


if __name__ == "__main__":
    unittest.main()
