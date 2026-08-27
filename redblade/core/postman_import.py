"""Import endpoints from Postman collections for API Discovery phase."""

import json
from pathlib import Path
from rich.console import Console

console = Console()


class PostmanImporter:
    """Parse Postman collection v2.1 format and extract endpoints."""

    def import_collection(self, filepath: str) -> list[dict]:
        """Import endpoints from a Postman collection JSON file."""
        path = Path(filepath)
        if not path.exists():
            console.print(f"[yellow]  ⚠ Postman collection not found: {filepath}[/yellow]")
            return []

        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as e:
            console.print(f"[yellow]  ⚠ Failed to parse Postman collection: {e}[/yellow]")
            return []

        endpoints = []
        self._extract_items(data.get("item", []), endpoints)

        console.print(f"[green]  ✓ Imported {len(endpoints)} endpoints from Postman collection[/green]")
        return endpoints

    def _extract_items(self, items: list, endpoints: list, prefix: str = ""):
        """Recursively extract endpoints from Postman items."""
        for item in items:
            if "item" in item:
                # It's a folder
                folder_name = item.get("name", "")
                self._extract_items(item["item"], endpoints, f"{prefix}/{folder_name}")
            elif "request" in item:
                req = item["request"]
                method = req.get("method", "GET")

                # Parse URL
                url_obj = req.get("url", {})
                if isinstance(url_obj, str):
                    url = url_obj
                else:
                    raw = url_obj.get("raw", "")
                    url = raw

                endpoints.append({
                    "name": item.get("name", ""),
                    "method": method,
                    "url": url,
                    "headers": req.get("header", []),
                    "body": req.get("body", {}),
                    "folder": prefix,
                })
