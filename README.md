# IDABitfieldsForPseudocode

IDABitfieldsForPseudocode is an IDA Pro / Hex-Rays plugin that rewrites common raw bit-test pseudocode patterns into named bitfield member accesses.

It is meant for databases where structures already contain useful one-bit bitfield members, but the decompiler still prints byte/bit masking such as:

```c
if ( (*(this + 0x10) & 0x10) != 0 )
```

When the pointed-to type has a matching bitfield, the plugin rewrites the pseudocode text to:

```c
if ( this->bSomeFlag )
```

Hovering the rewritten synthetic member shows the original bit location and type information, for example:

```text
(off=0x60 bit=7) unsigned __int8 : 1
```

## Features

- Rewrites direct typed-pointer bit tests into named bitfield accesses.
- Handles some temporary-byte-load and shifted-temp patterns emitted by Hex-Rays.
- Handles simple packed bit assignment/store patterns.
- Preserves pseudocode coloring closely enough for the rewritten expression to fit into the surrounding text.
- Adds hover hints for synthetic bitfield members, including byte offset, bit index, and bitfield type.

The plugin changes the displayed pseudocode text after Hex-Rays has printed the function. It does not modify the database, ctree, microcode, structure definitions, or decompiler output saved elsewhere.

## Requirements

- IDA Pro with Hex-Rays Decompiler.
- IDA SDK / ida-cmake compatible with your IDA version.
- CMake 3.27 or newer.
- A C++17 compiler supported by the IDA SDK build system.
- On Windows, Visual Studio / MSBuild.

This repository has been developed and tested with IDA 9.3 on Windows.

## Build

Set `IDASDK` to the IDA SDK root before configuring. In this workspace, that is the directory containing the SDK `src` folder.

### Windows

From a Developer Command Prompt or a shell where MSBuild is available:

```bat
build.bat
```

The script configures CMake, builds the Release plugin, and copies the output files to:

```text
out\IDABitfieldsForPseudocode\
```

Expected output files:

```text
out\IDABitfieldsForPseudocode\IDABitfieldsForPseudocode.dll
out\IDABitfieldsForPseudocode\ida-plugin.json
```

### Linux / macOS Shell

```sh
./build.sh
```

The shell script performs the same configure/build/copy flow and stages output in:

```text
out/IDABitfieldsForPseudocode/
```

## Manual CMake Build

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --target IDABitfieldsForPseudocode
```

The IDA SDK CMake helpers place the built plugin under the SDK binary plugin directory. The helper scripts copy it from there into the local `out` directory so it is easy to find.

## Install

Copy the staged plugin folder into IDA's plugin directory.

For a per-installation Windows install, copy:

```text
out\IDABitfieldsForPseudocode
```

to:

```text
C:\Program Files\IDA Professional 9.3\plugins\IDABitfieldsForPseudocode
```

The final installed layout should include:

```text
IDABitfieldsForPseudocode.dll
ida-plugin.json
```

Restart IDA after installing or replacing the DLL.

## Usage

1. Open a database with Hex-Rays available.
2. Ensure relevant local variables or pointers have structure types.
3. Ensure the target structures define one-bit bitfields at the correct offsets.
4. Open or refresh pseudocode.

When a recognized raw bit test maps to a one-bit bitfield, the displayed pseudocode line is rewritten automatically.

## Notes

- The plugin currently resolves bitfields from typed local variables and member paths visible in pseudocode.
- If Hex-Rays prints an integer temporary with no useful pointer type, the plugin cannot infer the structure and leaves the expression unchanged.
- The hover text is implemented through IDA custom-viewer hints because rewritten text is synthetic and does not always map to a native Hex-Rays ctree item.
- The plugin emits a debug log named `IDABitfieldsForPseudocode_runtime.log` in IDA's user directory.
