# The part of Fastwarden that home-manager cannot install: polkit reads actions only
# from the system profile. Without it, unlocking with the system password or a
# fingerprint is not available.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.programs.fastwarden;
  policy = pkgs.runCommandLocal "fastwarden-polkit-policy" { } ''
    install -Dm644 ${../polkit/org.fastwarden.Fastwarden.policy} \
      $out/share/polkit-1/actions/org.fastwarden.Fastwarden.policy
  '';
in
{
  options.programs.fastwarden.systemUnlock = lib.mkEnableOption "unlocking Fastwarden with the system password or a fingerprint";

  config = lib.mkIf cfg.systemUnlock {
    security.polkit.enable = true;
    environment.systemPackages = [ policy ];
  };
}
