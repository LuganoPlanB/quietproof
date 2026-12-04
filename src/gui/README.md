# Native GUI shell

The optional Linux application uses Nuklear's SDL renderer and SDL2 >=2.0.22.
Supply the existing LongfellowZK SDK, libcurl development package and an SDL2
CMake package through `CMAKE_PREFIX_PATH`, then configure:

```sh
cmake -S . -B build-gui -DQUIETPROOF_BUILD_GUI=ON -DQUIETPROOF_BUILD_RPC=ON
cmake --build build-gui --target quietproof-prover-gui
./build-gui/quietproof-prover-gui
ctest --test-dir build-gui -R '^quietproof-gui-' --output-on-failure
```

GUI defaults OFF. Its SDL/Nuklear dependencies do not enter exported library
targets, CLI-only or WASI configurations. GUI ON with RPC OFF is rejected.

Open a v4 request and review its contents, then select the matching private receipt and approve proving. Save the verified proof and return it to the verifier. [Native GUI guide](../../docs/guide/native-gui.md).
