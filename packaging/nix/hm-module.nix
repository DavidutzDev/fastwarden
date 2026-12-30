{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.programs.fastwarden;
  json = pkgs.formats.json { };
  runtimeSocket = "fastwarden/ssh-agent.sock";
  agentVariable = {
    SSH_AUTH_SOCK =
      if cfg.sshAgent.socket == null then
        "\${XDG_RUNTIME_DIR}/${runtimeSocket}"
      else
        cfg.sshAgent.socket;
  };
in
{
  options.programs.fastwarden = {
    enable = lib.mkEnableOption "Fastwarden, a desktop client for Bitwarden-compatible servers";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.fastwarden;
      defaultText = lib.literalExpression "pkgs.fastwarden";
      description = "The Fastwarden package.";
    };

    service = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Whether to start Fastwarden with the graphical session, without a window. The
        SSH agent and the browser extension only work while it runs.
      '';
    };

    sshAgent = {
      enable = lib.mkEnableOption "the SSH agent of Fastwarden as the agent of the session";

      socket = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        example = lib.literalExpression ''"''${config.home.homeDirectory}/.bitwarden-ssh-agent.sock"'';
        description = ''
          Where the agent listens. `null` is `$XDG_RUNTIME_DIR/fastwarden/ssh-agent.sock`.
          The example is the path of the official app, which must not run then.
        '';
      };
    };

    settings = lib.mkOption {
      inherit (json) type;
      default = { };
      example = {
        theme = "System";
        show_website_icons = false;
      };
      description = ''
        The content of `~/.config/fastwarden/settings.json`. The file is read-only if
        this is set, so the app cannot save changes from its settings page.
      '';
    };

    themes = lib.mkOption {
      type = lib.types.attrsOf (lib.types.either lib.types.path json.type);
      default = { };
      example = {
        night = {
          base = "dark";
          colors.accent = "#7aa2f7";
        };
      };
      description = "Color themes by name, as a file or as its content.";
    };
  };

  config = lib.mkIf cfg.enable {
    home.packages = [ cfg.package ];

    xdg.configFile = {
      "fastwarden/settings.json" = lib.mkIf (cfg.settings != { }) {
        source = json.generate "fastwarden-settings.json" cfg.settings;
      };
    }
    // lib.mapAttrs' (
      name: theme:
      lib.nameValuePair "fastwarden/themes/${name}.json" {
        source =
          if builtins.isPath theme || lib.isDerivation theme || lib.isStorePath theme then
            theme
          else
            json.generate "fastwarden-theme-${name}.json" theme;
      }
    ) cfg.themes;

    home.sessionVariables = lib.mkIf cfg.sshAgent.enable agentVariable;
    systemd.user.sessionVariables = lib.mkIf cfg.sshAgent.enable agentVariable;

    # The options of packaging/fastwarden.service, which explains them.
    systemd.user.services.fastwarden = lib.mkIf cfg.service {
      Unit = {
        Description = "Fastwarden password vault, SSH agent and browser unlock";
        PartOf = [ "graphical-session.target" ];
        After = [ "graphical-session.target" ];
        Requisite = [ "graphical-session.target" ];
      };
      Service = {
        ExecStart = "${lib.getExe cfg.package} --background";
        Restart = "on-failure";
        RestartSec = 5;
        Slice = "app-graphical.slice";
        LimitCORE = 1;
        MemorySwapMax = 0;
        NoNewPrivileges = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
      }
      // lib.optionalAttrs cfg.sshAgent.enable {
        # Turns the agent on, whatever the settings say.
        Environment = [
          "FASTWARDEN_SSH_SOCKET=${
            if cfg.sshAgent.socket == null then "%t/${runtimeSocket}" else cfg.sshAgent.socket
          }"
        ];
      };
      Install.WantedBy = [ "graphical-session.target" ];
    };
  };
}
