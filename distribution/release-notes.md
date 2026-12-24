## Shared llama.cpp runtime with Opera Desktop

When Sampler-Hub runs embedded inside Opera Desktop, both now share the same `llama-server` process and installed GGUF models instead of running separate copies. Turning off or stopping the embedded hub keeps desktop on-device chat running, and hub context settings take precedence when set.

Update Opera to use the integrated desktop `llama.cpp` provider with shared models.

## Download and Windows cleanup fixes

- Fixed progress reporting and naming for nested Hugging Face paths, split models, and multimodal projectors (`mmproj`).
- Scoped `reasoning = off` presets cleanly per model.
- Added a Windows job object and retry cleanup so deleting or restarting a loaded model no longer fails with file-lock errors.
