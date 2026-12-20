# For NixOS without flakes: nix-shell --run "./nix-tool"
{ pkgs ? import <nixpkgs> { } }:
pkgs.mkShell { packages = [ pkgs.python3 ]; }
