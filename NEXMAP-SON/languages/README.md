# Nexmap language packs

Nexmap bundles Turkish, English, and 63 additional language choices. Their main scan and catalog controls are translated; labels without a bundled translation fall back to English. Additional community JSON packs can be installed from Language Center. Nexmap does not currently publish a hosted language catalog.

## Make a pack

Copy `translation-template.json`, choose a unique display name and language code, then translate the original Turkish interface strings in `translations`. Keep every source key unchanged. Missing keys in optional community packs fall back to Turkish. Nmap and IANA descriptions are source data and are not translated by the interface pack.

```json
{
  "name": "Español",
  "code": "es",
  "translations": {
    "Yeni tarama": "Nuevo escaneo",
    "TARAMA SONUÇLARI": "RESULTADOS DEL ESCANEO"
  }
}
```

Use a 2–3 letter lowercase language code, optionally followed by an uppercase region such as `pt-BR`. Keep packs at or below 1 MB and 5,000 translation entries. A user can import a local JSON file from **Tools → Language center…**. For one-click downloads, host the pack at an HTTPS URL and publish a catalog like this:

```json
{
  "languages": [
    {"name": "Español", "code": "es", "url": "https://example.org/es.json"}
  ]
}
```

Users set the HTTPS URL of this catalog in **Tools → Language center… → Catalog address…**. The UI only lists actual entries in the configured catalog; without a catalog, users can still import local packs.

Only install packs from sources you trust. A pack controls displayed text only; it is not executable code.

## Contribute

Contributors can publish packs in this folder or in a separate repository and share the HTTPS raw-file link. Please include the language name/code and check the translation for clarity and layout length.
