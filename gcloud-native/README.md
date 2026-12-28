# Triad by Veklom — Google Cloud Native Edition (`gcloud-native/`)

Cloud-native deployment package for **Google Cloud Run** in **`northamerica-northeast1` (Montréal, Canada)** for Canadian data sovereignty (PIPEDA / Québec Law 25):

- **`src/cloudrun-entry.ts`**: TypeScript Cloud Run entrypoint binding `0.0.0.0:$PORT` (default `8080`), trusting Google Front End (`X-Forwarded-For` / `X-Forwarded-Proto`), exposing `/healthz` + `/readyz`, and supporting Google Cloud Secret Manager env injection.
- **`Dockerfile`**: Multi-stage Linux container bundling compiled Rust `triad-core-mcp` + Node 22 LTS + `dist/` Web Console (zero Windows Smart App Control friction).
- **`service.yaml`**: Declarative Cloud Run v2 manifest (`northamerica-northeast1`, Secret Manager bindings, min/max concurrency, CPU boost).
- **`cloudbuild.yaml`**: One-command `gcloud builds submit --config gcloud-native/cloudbuild.yaml`.

## Deploy in 1 Command
```bash
gcloud builds submit --config gcloud-native/cloudbuild.yaml --project YOUR_GCP_PROJECT_ID
```
