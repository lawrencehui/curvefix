{
  services.openssh.settings.KexAlgorithms = [ "curve25519-sha256" "curve25519-sha256@libssh.org" ];
  programs.ssh.kexAlgorithms = [ "mlkem768x25519-sha256" "curve25519-sha256" ];
}
