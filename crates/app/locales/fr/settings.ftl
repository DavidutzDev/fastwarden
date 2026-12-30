# Les paramètres, et ce que Fastwarden fait hors de sa fenêtre.

# Questions d'autres programmes
refuse = Refuser
space-agrees = Entrée n'accepte jamais ici, car elle peut être destinée à une autre fenêtre. Appuyez sur Espace ou cliquez.
refused-in = Refus dans { $seconds } s sans réponse
more-questions = { $count ->
    [one] { $count } autre demande attend
   *[other] { $count } autres demandes attendent
}
account = Compte
ssh-title-login = { $program } veut se connecter à { $host }
ssh-title-login-unknown = { $program } veut se connecter à un serveur
ssh-title-git = { $program } veut signer un commit ou un tag
ssh-title-file = { $program } veut signer un fichier
ssh-title-other = { $program } veut utiliser une clé SSH
ssh-server-untold = Le programme ne dit pas lequel
ssh-server-unknown = Inconnu, sa clé n'est pas dans vos serveurs connus
ssh-forwarded-by = La demande vient de { $host }, par une connexion qui transmet votre agent. N'acceptez que si vous y avez lancé quelque chose.
ssh-forwarded = La demande vient d'un autre ordinateur, par une connexion qui transmet votre agent. N'acceptez que si vous y avez lancé quelque chose.
ssh-new-server = Vous ne vous êtes jamais connecté à ce serveur. Vérifiez son empreinte.
ssh-program-from = { $program }, lancé par { $parents }
ssh-key = Clé
ssh-program = Programme
ssh-user = Utilisateur
ssh-namespace = Usage
ssh-until-locked = Jusqu'au verrouillage
ssh-until-locked-covers = Tout ce qui lance ce programme peut se connecter à ce serveur en tant que { $user } avec cette clé, sans question. Les autres serveurs, utilisateurs, clés et programmes demandent toujours.
ssh-until-locked-covers-forwarded = Tout programme qui a accès à votre agent là-bas peut se connecter à ce serveur en tant que { $user } avec cette clé, sans question. Les autres serveurs, utilisateurs et clés demandent toujours.
allow-once = Autoriser une fois
allow-until-locked = Jusqu'au verrouillage
browser-unknown = Un navigateur
browser-unlock-title = { $browser } veut déverrouiller votre coffre
browser-unlock-text = L'extension Bitwarden reçoit la clé de ce compte. Elle peut tout y lire jusqu'à ce que vous la verrouilliez là-bas. Votre système demande ensuite votre mot de passe ou votre empreinte.
browser-confirm-title = { $browser } demande si c'est bien vous
browser-confirm-text = L'extension Bitwarden veut une confirmation avant de continuer.
browser-unlock-action = Déverrouiller le navigateur
browser-confirm-action = C'est moi
waiting-program = { $program } attend une clé SSH de votre coffre.

# Un autre appareil se connecte
request-title = Demande de connexion
request-notification = { $device } veut se connecter en tant que { $email }
request-device = Appareil
request-place = Adresse
request-time = Heure
request-text = Quelqu'un essaie de se connecter en tant que { $email }. N'approuvez que si la phrase ci-dessous est celle affichée sur cet appareil.
request-approve = Approuver
request-approved = L'appareil peut maintenant se connecter
request-refused = La demande a été refusée
request-gone = Cette demande a expiré ou un autre appareil y a répondu.

# Accès rapide et commandes
quick-access = Accès rapide
quick-access-open = Ouvrir l'accès rapide
quick-search = Rechercher dans le coffre
quick-locked = Votre coffre est verrouillé.
quick-signed-out = Aucun compte n'est connecté.
quick-empty = Ce coffre ne contient encore aucun élément.
quick-nothing = Aucun résultat pour « { $query } ».
fill-search = Rechercher un identifiant à saisir
fill-username = Saisir le nom d'utilisateur
fill-password = Saisir le mot de passe
fill-code = Saisir le code
fill-value = Saisir la valeur
quick-for = Pour « { $title } »
quick-others = Autres éléments
palette-search = Rechercher un élément ou une commande
vault-opening = Ouverture du coffre
run-command = Exécuter
open-item = Ouvrir
type-it = Saisir l'identifiant
nothing-to-copy = Cet élément n'a rien à copier.
no-username = Cet élément n'a pas de nom d'utilisateur.
no-password = Cet élément n'a pas de mot de passe utilisable.
no-code = Cet élément n'a pas de code de vérification.
typing-unavailable = Votre bureau ne laisse pas Fastwarden écrire dans les autres fenêtres.
typing-failed = Fastwarden n'a pas pu écrire dans l'autre fenêtre. Copiez plutôt les valeurs.
command-vault = Aller au coffre
command-generator = Aller au générateur
command-send = Aller à Send
command-settings = Paramètres, { $section }

# Zone de notification
tray-show = Afficher Fastwarden
tray-lock-account = Verrouiller { $account }
tray-generator = Générateur
tray-locked = Fastwarden est verrouillé
tray-unlocked = Fastwarden est déverrouillé
quit = Quitter Fastwarden

# Paramètres
settings = Paramètres
settings-account = Compte
settings-security = Sécurité
settings-general = Général
settings-integrations = Intégrations
settings-about = À propos
settings-search = Rechercher un paramètre
settings-found-in = { $section }, { $group }
settings-nothing = Aucun paramètre ne correspond à « { $query } ».
settings-read-only = Un autre programme écrit ces paramètres, sans doute home-manager. Modifiez-les dans sa configuration. Le fichier est { $file }. La section Compte et le verrouillage restent modifiables ici.
change = Modifier
copy-lines = Copier
try-again = Réessayer
seconds = { $count ->
    [one] { $count } seconde
   *[other] { $count } secondes
}
minutes = { $count ->
    [one] { $count } minute
   *[other] { $count } minutes
}
hours = { $count ->
    [one] { $count } heure
   *[other] { $count } heures
}

# Sécurité
group-unlock = Déverrouillage
pin-setting = Déverrouiller avec un code PIN
pin-help = Plus court que le mot de passe maître, et valable sur cet ordinateur seulement. Cinq erreurs le désactivent.
pin-forbidden = Votre organisation n'autorise pas le code PIN.
pin-off = Le code PIN est désactivé
pin-on = Votre code PIN déverrouille maintenant le coffre
pin-title = Choisissez un code PIN
pin-text = Les lettres sont permises. Un code plus long protège mieux si quelqu'un copie les fichiers de cet ordinateur.
pin-repeat = Répétez le code PIN
pin-action = Utiliser ce code
pin-short = Utilisez au moins { $count } caractères.
pins-differ = Les deux codes ne sont pas identiques.
system-setting = Déverrouiller avec le système
system-help = Votre mot de passe de session, ou votre empreinte si elle est enregistrée.
system-missing = Ce système ne peut pas le demander. Il faut polkit avec un agent de mot de passe, le fichier de règles de Fastwarden et un trousseau.
system-prompt = Demander dès le démarrage
system-prompt-help = La fenêtre du système s'ouvre d'elle-même sur le premier écran de verrouillage.
system-on = Le système déverrouille maintenant le coffre
system-off = Le déverrouillage par le système est désactivé
no-keyring = Aucun trousseau n'a pris le jeton qui vous garde connecté. Il est donc dans un fichier que seul votre utilisateur peut lire. Votre coffre reste chiffré. Un trousseau comme GNOME Keyring ou KWallet le protège mieux.
system-not-confirmed = Le système n'a pas confirmé que c'est vous. Rien n'a changé.
password-on-restart = Mot de passe maître au redémarrage
password-on-restart-help = À chaque démarrage de Fastwarden, le premier déverrouillage demande le mot de passe maître. Sinon, la clé qu'ouvre le code PIN est sur le disque, et celle du déverrouillage par le système est dans le trousseau, où vos autres programmes peuvent la lire.
group-lock = Verrouillage, pour tous les comptes
timeout = Verrouiller après
timeout-help = Compté depuis votre dernière action dans Fastwarden.
timeout-limited = Votre organisation autorise au plus : { $limit }.
timeout-now = Immédiatement
timeout-idle = Quand l'ordinateur est inactif
timeout-sleep = Quand l'ordinateur se met en veille
timeout-screen = Quand l'écran se verrouille
timeout-restart = Quand Fastwarden redémarre
timeout-never = Jamais
timeout-never-title = Ne jamais verrouiller ?
timeout-never-text = Les clés des coffres de tous vos comptes sont alors enregistrées sur cet ordinateur. Toute personne qui peut lire vos fichiers peut les ouvrir.
timeout-never-action = Ne jamais verrouiller
timeout-custom = Autre durée
timeout-custom-title = Verrouiller après une autre durée
timeout-custom-action = Utiliser cette durée
timeout-hours = Heures
timeout-minutes = Minutes
timeout-range = Choisissez entre 1 minute et 30 jours.
timeout-action = Ensuite
action-lock = Verrouiller
action-lock-help = Le coffre reste sur cet ordinateur, chiffré.
action-sign-out = Se déconnecter
action-sign-out-help = Le coffre quitte cet ordinateur. Il faut le serveur pour revenir.
action-forced = Votre organisation en décide.
group-password = Mot de passe maître
change-password-help = Vous vous reconnecterez sur vos autres appareils.
master-password-changed = Votre mot de passe maître a été modifié
rotate-key = Créer aussi une nouvelle clé de chiffrement
rotate-key-help = Utile seulement si quelqu'un a pu obtenir votre clé actuelle. Tout le coffre est chiffré à nouveau, et vos autres appareils sont déconnectés.
rotate-asking = Demande au serveur qui recevra la nouvelle clé
rotate-people = Ces personnes et organisations peuvent ouvrir votre coffre et recevront la nouvelle clé. Demandez à chacune sa phrase d'empreinte. Si une seule diffère, annulez, car quelqu'un essaie peut-être de voler votre clé.
rotate-contact = Contact d'urgence
rotate-organization = Organisation qui peut réinitialiser votre mot de passe
rotate-compared = J'ai comparé chaque phrase
rotate-compare-first = Comparez d'abord les phrases d'empreinte, puis cochez la case.
no-master-password = Ce compte n'a pas de mot de passe maître.
kdf-setting = Paramètres de chiffrement
kdf-help = Le travail nécessaire pour essayer un mot de passe maître.
kdf-text = Des valeurs plus hautes protègent mieux un mot de passe faible et ralentissent chaque déverrouillage. Un vieux téléphone peut échouer avec beaucoup de mémoire. Tous vos appareils sont déconnectés.
kdf-algorithm = Algorithme
kdf-iterations = Itérations
kdf-iterations-range = 2 à 10
kdf-memory = Mémoire en Mio
kdf-memory-range = 16 à 1024
kdf-parallelism = Threads
kdf-parallelism-range = 1 à 16
kdf-pbkdf2-range = Entre 600000 et 2000000.
kdf-argon-range = Vérifiez que les trois nombres sont dans leurs limites.
kdf-action = Enregistrer
kdf-changed = Les paramètres de chiffrement ont été modifiés
changed-sign-in-again = { $done }. Reconnectez-vous aussi sur cet appareil.
two-step = Connexion en deux étapes
two-step-help = Elle se règle dans le coffre web de votre serveur.
open-web-vault = Ouvrir le coffre web
devices = Appareils
phrase-help = Comparez-la quand un autre appareil ou un administrateur en montre une pour ce compte.
devices-loading = Demande de vos appareils au serveur
device-seen = utilisé { $when }
device-trusted = de confiance
device-this = Cet appareil
device-waits = Attend votre accord pour se connecter
device-review = Examiner
group-account = Connecté en tant que
group-delete = Suppression du compte
group-after-start = Après un démarrage, pour tous les comptes
delete-account = Supprimer le compte
delete-account-help = Supprime { $email } et tout le contenu de son coffre du serveur.
delete-account-open = Supprimer le compte
delete-account-text = Le coffre, les Sends et les pièces jointes de { $email } sont supprimés du serveur pour toujours. Personne ne peut les récupérer. Exportez d'abord votre coffre si vous pouvez en avoir besoin.
delete-account-action = Supprimer pour toujours
account-deleted = Le compte a été supprimé

# Général
group-appearance = Apparence
theme = Thème
theme-system = Système
themes-folder = Vos propres thèmes
themes-folder-help = Un fichier JSON dans ce dossier est un thème. Les changements se voient aussitôt.
themes-folder-open = Ouvrir le dossier
language = Langue
language-system = Celle du système
zoom = Taille
zoom-help = Ctrl avec + ou - la change aussi.
website-icons = Icônes des sites
website-icons-help = Votre serveur les télécharge, il apprend donc pour quels sites vous avez des identifiants.
reduce-motion = Réduire les animations
reduce-motion-help = Supprime les animations, même si votre bureau les active.
group-copying = Copie
clear-clipboard = Vider le presse-papiers après
clear-clipboard-help = Seulement ce que Fastwarden a copié, et seulement si c'est encore là.
clear-never = Jamais
quick-copy = Toujours montrer les boutons de copie dans la liste
quick-copy-help = Sinon ils apparaissent sous le pointeur et sur l'élément choisi.
minimize-on-copy = Réduire la fenêtre après une copie
group-running = Fonctionnement
run-in-background = Rester actif sans fenêtre
run-in-background-help = L'agent SSH, les navigateurs et l'accès rapide en ont besoin.
background-needed = Les clés SSH et le déverrouillage du navigateur s'arrêtent quand vous fermez la fenêtre.
tray-icon = Icône dans la zone de notification
tray-icon-help = GNOME a besoin d'une extension pour l'afficher.
open-at-login = Ouvrir à la connexion
login-looking = Examen de votre session
login-managed = La configuration de votre système démarre Fastwarden. Modifiez-la là-bas.
login-unit = Démarre fastwarden.service, sans fenêtre.
login-entry = Démarre sans fenêtre.
login-failed = Ce réglage n'a pas pu changer : { $reason }

# Intégrations
ssh-agent = Agent SSH
ssh-help = Des programmes comme ssh et git utilisent les clés SSH de votre coffre. Les clés ne sortent jamais de Fastwarden.
ssh-forced = La variable FASTWARDEN_SSH_SOCKET le garde actif.
ssh-starting = Démarrage
ssh-running = { $count ->
    [0] Actif. Vos coffres ouverts ne contiennent aucune clé SSH.
    [one] Actif avec { $count } clé.
   *[other] Actif avec { $count } clés.
}
ssh-not-running = L'agent n'est pas actif
ssh-taken = Un autre programme répond sur ce socket, sans doute l'application Bitwarden officielle. Quittez-la ou choisissez l'autre socket.
ssh-failed = L'agent n'a pas démarré : { $reason }
ssh-ask = Avant l'usage d'une clé
ssh-ask-always = Toujours demander
ssh-ask-always-help = Vous approuvez chaque usage dans une petite fenêtre.
ssh-ask-once = Demander une fois
ssh-ask-once-help = Une fois par clé, programme, serveur et utilisateur, jusqu'au verrouillage du coffre. Les signatures, comme celles des commits git, demandent toujours.
ssh-ask-never = Ne jamais demander
ssh-ask-never-help = Tous vos programmes peuvent utiliser les clés tant que le coffre est ouvert. Les demandes d'autres ordinateurs posent toujours la question.
ssh-socket = Socket
ssh-socket-own = Celui de Fastwarden
ssh-socket-own-help = Il fonctionne à côté d'un autre agent.
ssh-socket-bitwarden = Celui de Bitwarden
ssh-socket-bitwarden-help = Garde une configuration faite pour l'application officielle. Une seule des deux peut être active.
ssh-socket-forced = FASTWARDEN_SSH_SOCKET le fixe à { $path }
ssh-config = Pour ssh seulement
ssh-config-help = Ajoutez ceci à ~/.ssh/config.
ssh-variable = Pour tous les programmes
ssh-variable-help = La signature des commits git en a besoin. Ajoutez-la à l'environnement de votre session, par exemple dans ~/.profile, puis reconnectez-vous.
ssh-test = Test
ssh-test-help = Demande ses clés au socket, et à ssh quel socket il utilise.
ssh-test-action = Lancer le test
ssh-testing = Test en cours
ssh-test-failed = Rien d'utilisable n'a répondu : { $reason }
ssh-test-good = { $count ->
    [0] L'agent répond et ssh l'utilise. Il n'a pas encore de clé.
    [one] L'agent répond avec { $count } clé et ssh l'utilise.
   *[other] L'agent répond avec { $count } clés et ssh l'utilise.
}
ssh-test-elsewhere = { $count ->
    [0] L'agent répond sans clé, mais ssh interroge un autre socket. Utilisez un des deux blocs ci-dessus.
    [one] L'agent répond avec { $count } clé, mais ssh interroge un autre socket. Utilisez un des deux blocs ci-dessus.
   *[other] L'agent répond avec { $count } clés, mais ssh interroge un autre socket. Utilisez un des deux blocs ci-dessus.
}
ssh-test-no-ssh = { $count ->
    [0] L'agent répond. Il n'a pas encore de clé. Il n'y a pas de programme ssh à vérifier ici.
    [one] L'agent répond avec { $count } clé. Il n'y a pas de programme ssh à vérifier ici.
   *[other] L'agent répond avec { $count } clés. Il n'y a pas de programme ssh à vérifier ici.
}
group-browsers = Navigateurs
browser-setting = Déverrouiller l'extension du navigateur
browser-help = L'extension Bitwarden s'adresse à Fastwarden au lieu de demander le mot de passe maître. Vous confirmez à chaque fois avec votre mot de passe de session ou votre empreinte.
browser-needs-system = Votre système ne peut pas demander votre mot de passe, donc Fastwarden ne donne aucune clé à l'extension. Il faut polkit avec un agent de mots de passe, et le fichier de règles de Fastwarden.
browser-failed = Cela n'a pas fonctionné : { $reason }
browser-no-proxy = Le programme fastwarden-browser-proxy manque dans cette installation.
browser-none = Aucun navigateur pris en charge n'a été trouvé. Démarrez votre navigateur une fois, puis revenez.
browser-state-off = Non connecté
browser-state-on = Connecté
browser-state-broken = Connecté à un Fastwarden qui n'est plus là
browser-state-foreign = Connecté à un autre programme, sans doute l'application Bitwarden officielle
browser-add = Connecter
browser-remove = Déconnecter
browser-repair = Reconnecter
browser-replace = Connecter à Fastwarden
browser-added = { $browser } peut maintenant joindre Fastwarden
browser-removed = { $browser } ne peut plus joindre Fastwarden
browser-replace-title = Remplacer l'autre programme ?
browser-replace-text = { $browser } s'adressera à Fastwarden, et non plus au programme actuel. L'application officielle reprend la place si elle démarre avec son intégration activée.
browser-replace-action = Connecter à Fastwarden
browser-allow = Activez aussi le déverrouillage biométrique dans l'extension, sous Paramètres, Sécurité du compte. Un navigateur déjà ouvert peut avoir besoin d'un redémarrage.
group-shortcuts = Raccourcis
shortcut = Raccourci global pour l'accès rapide
shortcut-help = Ouvre une petite fenêtre de recherche depuis tout programme. Votre bureau choisit les touches.
shortcut-asking = Votre bureau vous interroge sur les touches
shortcut-on = { $keys } ouvre l'accès rapide.
shortcut-on-untold = Il est actif. Les réglages de votre bureau montrent les touches.
shortcut-refused = Le bureau ne l'a pas autorisé. Désactivez-le puis réactivez-le pour être interrogé à nouveau.
shortcut-unavailable = Ce bureau n'offre pas de raccourcis globaux aux programmes. Utilisez les commandes ci-dessous.
shortcut-own = Commandes pour vos propres raccourcis
shortcut-own-help = Pour les bureaux où vous écrivez les raccourcis vous-même, comme Hyprland et Sway.
typing-offered = Ctrl+Entrée dans l'accès rapide écrit l'identifiant dans la fenêtre d'où vous venez.

# À propos
version = Version { $version }
not-affiliated = Fastwarden est un programme indépendant. Il n'est pas affilié à Bitwarden Inc.
license = Licence
license-help = Mozilla Public License 2.0. Vous pouvez utiliser, modifier et partager Fastwarden.
license-open = Lire la licence
third-party = Le travail des autres
third-party-help = Les bibliothèques, polices et icônes de Fastwarden, avec leurs licences.
third-party-open = Afficher les licences
