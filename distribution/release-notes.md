## More models in the catalog

The model catalog now grows beyond the hand picked list. Once an admin agrees in Opera, the hub adds popular chat models from Hugging Face (Qwen, Gemma, Llama, Mistral, DeepSeek and more), one Q4 file each, from trusted makers only. The list is kept for a day.

The hub never contacts Hugging Face for the catalog before an admin agrees. After that, it refreshes on its own when update checks are on, otherwise only when an admin opens the models page in Opera.

Update Opera to get the agreement prompt and the longer catalog.

## Disk and memory checks

The hub refuses a download before writing anything when the disk lacks room, and keeps 1 GB free. Opera shows the room left and warns when a model is larger than half of the hub memory.

## Split models

Models cut in several files (`-00001-of-00002.gguf`), even in sub folders, show up as one model with one progress bar. Finished parts are kept when a download restarts.
