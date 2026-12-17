# What we found in C:\Program Files\Unicorn Soft\Unicorn HTTPS\UnicornHTTPS.exe

UnicornHTTPS.exe is a program for Windows, built for x86_64 (64-bit). It looks like it was made with .NET (C#, F# or VB). It appears to be packed or protected (Compressed or encrypted code), so most of its real code is hidden until it runs. It has no native symbol table, but its function names are kept in .NET metadata. This is a .NET assembly: use the .NET tools for readable C#-level results.

Evidence ev_3cbd55fc40508facfedecd94b507634f0093bc7323946f23d4ac2759fcea5b2e.

```json
{
  "architecture": "x86_64",
  "bits": 64,
  "dotnet_arch": "x64",
  "entry_point": null,
  "format": "pe",
  "format_name": "PE (Windows)",
  "kind": "executable",
  "libraries": [],
  "next_steps": [
    {
      "tool": "core_overview_show",
      "why": "check section entropy; packed code must be unpacked (run in a sandbox) before static analysis helps"
    },
    {
      "tool": "managed_assembly_show",
      "why": ".NET code decompiles far better as .NET than as machine code"
    },
    {
      "tool": "native_functions_list",
      "why": "every function we found"
    },
    {
      "tool": "native_strings_find",
      "why": "find text the program shows or uses"
    },
    {
      "tool": "native_function_study",
      "why": "a full dossier on one function (start with main or the entry point)"
    },
    {
      "tool": "core_feature_find",
      "why": "follow a word you see in the app to the code behind it"
    },
    {
      "tool": "native_pe_resources_list",
      "why": "icons, version information and the manifest"
    }
  ],
  "operating_system": "Windows",
  "plain_english": "UnicornHTTPS.exe is a program for Windows, built for x86_64 (64-bit). It looks like it was made with .NET (C#, F# or VB). It appears to be packed or protected (Compressed or encrypted code), so most of its real code is hidden until it runs. It has no native symbol table, but its function names are kept in .NET metadata. This is a .NET assembly: use the .NET tools for readable C#-level results.",
  "recommended_toolsets": [
    "core",
    "native",
    "managed",
    "formats"
  ],
  "stripped": false,
  "symbol_table_stripped": true,
  "toolchain_hints": [
    {
      "category": "runtime",
      "evidence": "CLR runtime header",
      "id": "dotnet",
      "label": ".NET (C#, F# or VB)",
      "strength": "strong"
    },
    {
      "category": "packer",
      "evidence": "section .text has entropy 7.43 bits/byte",
      "id": "high_entropy",
      "label": "Compressed or encrypted code",
      "strength": "weak"
    }
  ]
}
```

## Ghidra

Deep mode: Ghidra has analysed C:\Program Files\Unicorn Soft\Unicorn HTTPS\UnicornHTTPS.exe (0 min), so decompiling it is quick.

## How it looks running

Starting it for a picture didn't work (The program didn't show a window to picture.), so there's no picture of it running.
