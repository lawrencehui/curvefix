{ lib, cfg, ... }:
{
  options.services.openssh.settings = {
    KexAlgorithms = lib.mkOption {
      type = lib.types.nullOr (lib.types.listOf lib.types.str);
      default = [ "mlkem768x25519-sha256" "curve25519-sha256" ];
    };
  };
  config.environment.etc."ssh/sshd_config".text = ''
    KexAlgorithms ${lib.concatStringsSep "," cfg.KexAlgorithms}
  '';
  testing.KexAlgorithms = null;
}
