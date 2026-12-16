# AI and third-party software disclosure

Tether was developed with AI assistance. AI-generated suggestions were reviewed and integrated by the project author; this statement does not imply that every suggestion was correct or that AI performed a security audit.

The implementation includes standard open-source dependencies declared in `pyproject.toml` and `dashboard/package.json`, including FastAPI/Pydantic, SQLite, Docker SDK, cryptography, React/Next.js and related development tools. Their licenses and versions are declared by package metadata and lockfiles.

Optional planner/live-agent integrations use an external model API when configured. The deterministic allow/block path does not invoke an LLM. Do not send confidential repository content or credentials to an external model without an applicable review and authorization.

Tether was implemented for this project and does not intentionally copy implementation code from the products named in the implementation plan. This disclosure is not a dependency audit; run `make audit` to check current dependency advisories (network required).
