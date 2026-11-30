## llama.cpp shipped inside apps

An app that embeds the hub can now bring its own llama-server instead of letting the hub download one. The hub then runs it as is, never downloads or updates llama.cpp, and tells clients so: updating llama.cpp or switching to nightly is refused, and the app updates llama.cpp with its own releases.

Hubs that download llama.cpp themselves, the Linux, Windows and macOS installs, are unchanged.

Update Opera to see the llama.cpp state in the model settings and the notice on the App Store build.
