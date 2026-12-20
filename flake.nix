{
  description = "OpenWrt for TP-Link Archer AX50 v1";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs =
    { nixpkgs, ... }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      plugin = "${pkgs.gcc14.cc}/libexec/gcc/${pkgs.stdenv.hostPlatform.config}/${pkgs.gcc14.cc.version}/liblto_plugin.so";
      binutils-lto = pkgs.symlinkJoin {
        name = "binutils-lto";
        paths = [ pkgs.binutils ];
        postBuild = ''
          for t in ar nm ranlib; do
            rm $out/bin/$t
            printf '#!/bin/sh\nexec ${pkgs.binutils-unwrapped}/bin/%s --plugin ${plugin} "$@"\n' $t > $out/bin/$t
            chmod +x $out/bin/$t
          done
        '';
      };
      fhs = pkgs.buildFHSEnv {
        name = "openwrt-env";
        targetPkgs =
          p: with p; [
            bash binutils-lto bison bzip2 coreutils cpio curl diffutils elfutils file
            findutils flex gawk gcc14 gettext git gnugrep gnumake gnutar gzip libxslt
            ncurses openssl patch perl pkg-config python3 python3Packages.setuptools
            quilt rsync swig unzip util-linux wget which xz zlib zstd
          ];
        extraOutputsToInstall = [ "dev" ];
        profile = "export hardeningDisable=all FAKEROOTDONTTRYCHOWN=1";
        # tools/rust refuses to build when cargo would pick up a config from a parent dir
        extraBwrapArgs = [ "--tmpfs $HOME/.cargo" ];
      };
      build = pkgs.writeShellScript "ax50-build" ''
        set -eu
        ./scripts/feeds update -a
        ./scripts/feeds install -a
        cp ax50/diffconfig .config
        make defconfig
        make download -j8
        make -j"$(nproc)" "$@"
        ./ax50/mkfullimage.sh
      '';
    in
    {
      packages.${system}.env = fhs;
      devShells.${system}.default = fhs.env;
      apps.${system}.default = {
        type = "app";
        program = "${pkgs.writeShellScript "ax50" ''exec ${fhs}/bin/openwrt-env ${build} "$@"''}";
      };
      formatter.${system} = pkgs.nixfmt;
    };
}
