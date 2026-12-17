# Continuous integration

`ci.yml` is the GitHub Actions workflow for this repository. It runs gofmt,
`go vet`, `go test`, a build, and then a real `collect` followed by `verify` on
the runner, so the smoke test is the same command a reader would run.

It is not at `.github/workflows/ci.yml` yet because the token used to publish
this repository can push code but cannot create workflow files, and GitHub
rejects the whole push when one is included. Move it in when a token with the
`workflow` scope is available, or paste the file in through the GitHub web
editor:

```
mkdir -p .github/workflows && git mv ci/ci.yml .github/workflows/ci.yml
git commit -m "ci: turn on the workflow" && git push
```
