# Send, import, export and reports.

percent = { $count } %
remove = Retirer
choose-file = Choisir un fichier
not-a-file = Ce n'est pas un fichier.
file-unreadable = Impossible de lire ce fichier. Vérifiez qu'il existe encore et que vous avez le droit de l'ouvrir.

## Send

send = Send
send-all = Tous les Sends
send-texts = Sends de texte
send-files = Sends de fichier
send-chip-all = Tous
send-kind = Type
send-kind-text = Texte
send-kind-file = Fichier
send-search = Rechercher dans vos Sends
send-sort-name = nom
send-sort-deletion = date de suppression
send-new = Nouveau Send
send-edit = Modifier le Send
send-create = Créer le Send
send-save = Enregistrer le Send
send-empty = Aucun Send pour l'instant
send-empty-text = Un Send est un lien vers un texte ou un fichier. Il se supprime tout seul à la date que vous choisissez.
send-empty-texts = Aucun Send de texte pour l'instant
send-empty-texts-text = Envoyez un code ou une note par un lien qui se supprime tout seul.
send-empty-files = Aucun Send de fichier pour l'instant
send-empty-files-text = Envoyez un fichier par un lien qui se supprime tout seul.
send-policy = Votre organisation a désactivé Send. Vous pouvez encore copier et supprimer vos Sends.
send-mark-password = Protégé par un mot de passe
send-mark-emails = Réservé à certaines adresses e-mail
send-mark-disabled = Désactivé
send-mark-expired = Expiré
send-mark-limit = Nombre d'ouvertures atteint
left-none = moins d'une minute
left-minutes = { $count } min
left-hours = { $count ->
    [one] { $count } heure
   *[other] { $count } heures
}
left-days = { $count ->
    [one] { $count } jour
   *[other] { $count } jours
}
send-deleted-in = Supprimé dans { $time }
send-dead = Personne ne peut plus ouvrir ce lien. Raison : { $reason }
send-group-link = Lien
send-link = Adresse
send-copy-link = Copier le lien
send-link-copied = Lien copié
send-text-copied = Texte copié
send-group-content = Contenu
send-text = Texte à envoyer
send-group-access = Accès
send-access = Qui peut l'ouvrir
send-anyone = Toute personne qui a le lien
send-with-password = Toute personne qui a le lien et un mot de passe
send-with-emails = Seulement certaines adresses e-mail
send-opened-label = Ouvert
send-opened = { $count ->
    [one] { $count } fois
   *[other] { $count } fois
}
send-opened-of = { $count } fois sur { $most }
send-email-hidden = Cachée à la personne qui l'ouvre
send-group-time = Dates
send-deletes = Date de suppression
send-deletes-help = Le lien et son contenu sont alors supprimés définitivement.
send-expires = Date d'expiration
send-expires-help = Le lien ne s'ouvre plus à partir de cette date, mais vous gardez le Send.
send-never = Jamais
send-hours = { $count ->
    [one] Dans { $count } heure
   *[other] Dans { $count } heures
}
send-days = { $count ->
    [one] Dans { $count } jour
   *[other] Dans { $count } jours
}
send-custom = À une date de votre choix
send-date = Date
send-time = Heure
send-date-example = 2026-12-31
send-time-example = 18:30
send-date-invalid = Saisissez une date comme 2026-12-31 et une heure comme 18:30.
send-date-past = Choisissez un moment à venir.
send-date-far = Choisissez une date dans les 31 prochains jours.
send-name = Nom
send-name-help = La personne qui ouvre le lien le voit.
send-name-missing = Donnez un nom au Send.
send-text-missing = Saisissez le texte à envoyer.
send-hide-text = Cacher le texte tant que le lecteur ne demande pas à le voir
send-drop = Déposez un fichier ici, 500 Mo au plus
send-file-missing = Choisissez le fichier à envoyer.
send-file-large = Ce fichier dépasse 500 Mo. Choisissez un fichier plus petit.
send-file-remove = Choisir un autre fichier
send-file-fixed = Le fichier ne peut pas être remplacé. Créez un nouveau Send pour en envoyer un autre.
send-file-premium = Il faut un abonnement premium pour envoyer des fichiers. Vous pouvez envoyer un texte sans abonnement.
send-password-help = Transmettez-le autrement que le lien.
send-password-keep = Laissez vide pour garder le mot de passe actuel.
send-password-missing = Saisissez un mot de passe, ou laissez Fastwarden en créer un.
send-generate = Générer un mot de passe
send-emails = Adresses e-mail
send-emails-help = Séparez-les par des virgules. Chaque lecteur confirme son adresse avec un code.
send-emails-invalid = Saisissez une ou plusieurs adresses e-mail, séparées par des virgules.
send-emails-long = C'est trop long. Mettez moins d'adresses.
send-emails-premium = Il faut un abonnement premium pour réserver un Send à des adresses e-mail. Un mot de passe fonctionne sans abonnement.
send-more = Plus d'options
send-less = Moins d'options
send-most = Nombre maximal d'ouvertures
send-most-help = Laissez vide pour ne pas mettre de limite.
send-most-invalid = Saisissez un nombre entier, 1 ou plus.
send-hide-email = Cacher mon adresse e-mail au lecteur
send-hide-email-policy = Votre organisation demande de montrer votre adresse e-mail au lecteur.
send-disable = Désactiver ce Send, pour que personne ne puisse l'ouvrir
send-notes = Note privée
send-notes-help = Vous seul la voyez.
send-uploading = Envoi du fichier
send-uploading-stop = Annuler l'envoi
send-saved = Send enregistré
send-saved-copied = Send enregistré, lien copié
send-discard-title = Abandonner vos modifications ?
send-discard-text = Ce que vous avez saisi dans ce Send sera perdu.
send-discard = Abandonner
send-delete = Supprimer le Send
send-delete-title = Supprimer { $name } ?
send-delete-text = Son lien cesse aussitôt de fonctionner. Cette action est définitive.
send-deleted = Send supprimé
send-remove-password = Retirer le mot de passe
send-remove-password-title = Retirer le mot de passe ?
send-remove-password-text = Toute personne qui a le lien pourra alors ouvrir ce Send.
send-password-removed = Mot de passe retiré

## Import

import = Importer
import-search = Rechercher un programme
import-on-this-computer = Navigateurs de cet ordinateur
import-featured = Les plus utilisés
import-others = Autres programmes
import-no-format = Fastwarden ne lit aucun format nommé "{ $query }". La plupart des programmes savent écrire un fichier CSV : essayez celui d'un programme proche.
import-start = Choisissez où sont vos éléments
import-start-text = Fastwarden explique comment obtenir le fichier, et montre son contenu avant tout envoi.
import-how = Comment obtenir le fichier
import-drop = Déposez le fichier ici
import-paste = Coller le texte
import-paste-label = Contenu du fichier
import-paste-read = Lire le texte
import-use-file = Utiliser un fichier
import-browser-profile = Profil : { $profile }
import-browser-chromium = Fastwarden lit les mots de passe enregistrés dans ce navigateur. Votre système peut demander de déverrouiller son trousseau, qui contient la clé du navigateur.
import-browser-firefox = Fastwarden lit les mots de passe enregistrés dans ce navigateur. Si vous y avez défini un mot de passe principal, Fastwarden le demande.
import-browser-read = Lire les mots de passe
import-browser-files = Impossible de lire les fichiers de ce navigateur. Exportez ses mots de passe dans un fichier CSV, puis importez ce fichier.
import-browser-locked = Le trousseau est resté verrouillé. Déverrouillez-le quand votre système le demande, puis réessayez.
import-file-password = Mot de passe du fichier
import-file-text = Ce fichier est chiffré. Saisissez le mot de passe choisi à sa création.
import-primary-password = Mot de passe principal
import-primary-text = Ce navigateur protège ses mots de passe avec un mot de passe principal.
import-key-file = Fichier clé
import-open = Ouvrir le fichier
import-start-over = Retour
import-reading = Lecture de vos éléments
import-error-unsupported = Fastwarden ne lit pas cette version du format. Exportez à nouveau le fichier avec une version plus récente du programme.
import-error-format = Ce fichier n'est pas au format choisi. Vérifiez le programme et le fichier.
import-error-damaged = Ce fichier est abîmé. Exportez-le à nouveau.
import-error-large = Ce fichier est trop grand.
import-error-password-needed = Ce fichier demande un mot de passe.
import-error-password = Ce mot de passe est incorrect.
import-error-password-or-key = Le mot de passe ou le fichier clé est incorrect.
import-error-encrypted = Fastwarden ne sait pas ouvrir ce type de chiffrement. Exportez le fichier sans chiffrement.
import-error-account = Ce fichier a été chiffré par un autre compte, ou par celui-ci avant un changement de clé. Exportez-le à nouveau avec un mot de passe.
import-error-forbidden = Ce fichier contient des définitions qu'il n'est pas sûr de lire.
import-nothing = Il n'y a aucun élément dans ce fichier.
import-found = Ce que Fastwarden a trouvé
import-warnings = { $count ->
    [one] { $count } remarque
   *[other] { $count } remarques
}
import-more-warnings = { $count ->
    [one] et { $count } autre
   *[other] et { $count } autres
}
import-policy = Votre organisation demande à ses membres de ranger leurs éléments dans une organisation, pas dans leur propre coffre.
import-into-folder = Ranger dans le dossier
import-into-collection = Ranger dans la collection
import-no-collection = Aucune collection
import-choose-collection = Choisir une collection
import-action = { $count ->
    [one] Importer { $count } élément
   *[other] Importer { $count } éléments
}
import-duplicates = Les éléments déjà présents dans votre coffre ne sont pas reconnus. Ils y seront en double.
import-sending = Chiffrement et envoi de vos éléments
import-done = { $count ->
    [one] { $count } élément importé
   *[other] { $count } éléments importés
}
import-delete-file = Vérifiez que tout est là. Supprimez ensuite le fichier importé, car d'autres pourraient le lire.
import-show-vault = Voir mon coffre
import-again = Importer autre chose

## Export

export = Exporter
export-from = Exporter depuis
export-from-mine = Vos propres éléments et dossiers. Les éléments des organisations et ceux de la corbeille n'y sont pas.
export-from-organization = Tous les éléments et collections de l'organisation que vous pouvez voir.
export-from-managed = Les éléments des collections que vous gérez.
export-format = Format
export-encrypted = JSON chiffré
export-encrypted-help = Le meilleur choix pour une sauvegarde. Garde tous les types d'éléments.
export-json = JSON
export-json-help = Garde tous les types d'éléments. D'autres programmes savent le lire.
export-csv = CSV
export-csv-help = Un tableau avec seulement les identifiants et les notes. Les autres types d'éléments n'y sont pas.
export-zip = ZIP avec les pièces jointes
export-zip-help = Le fichier JSON et tous vos fichiers joints.
export-protect = Protection
export-by-password = Par un mot de passe
export-by-account = Pour ce compte seulement
export-password-help = Tout compte peut importer le fichier avec ce mot de passe. Sans lui, personne ne peut l'ouvrir.
export-restricted-help = Seul ce compte peut importer le fichier, et seulement tant que sa clé de chiffrement ne change pas.
export-password = Mot de passe du fichier
export-password-missing = Choisissez un mot de passe pour le fichier.
export-repeat = Répétez le mot de passe
export-plain-warning = Ce fichier n'est pas chiffré. Toute personne qui l'obtient peut lire tous vos mots de passe. Supprimez-le dès que vous n'en avez plus besoin.
export-master-help = Confirme que c'est bien vous.
export-no-master = Ce compte n'a pas de mot de passe maître. Fastwarden ne peut donc pas confirmer que c'est vous.
export-action = Exporter
export-no-access = Vous ne pouvez plus exporter les éléments de cette organisation.
export-failed = Impossible d'écrire le fichier. Choisissez un autre dossier, puis réessayez.
export-disk-full = Il n'y a pas assez de place pour le fichier. Libérez de l'espace, puis réessayez.
export-not-allowed-there = Vous ne pouvez pas écrire dans ce dossier. Choisissez-en un autre.
export-done = { $count ->
    [one] { $count } élément est maintenant dans { $file }
   *[other] { $count } éléments sont maintenant dans { $file }
}
export-done-attachments = { $count ->
    [one] { $count } élément est maintenant dans { $file }. Fichiers joints : { $attachments }
   *[other] { $count } éléments sont maintenant dans { $file }. Fichiers joints : { $attachments }
}
export-skipped = { $count ->
    [one] { $count } élément manque. Ce format n'a pas de place pour lui, ou il ne peut pas être déchiffré.
   *[other] { $count } éléments manquent. Ce format n'a pas de place pour eux, ou ils ne peuvent pas être déchiffrés.
}
export-missing = Fichiers joints qui n'ont pas pu être téléchargés
export-forbidden = Votre organisation ne permet pas d'exporter
export-forbidden-text = Adressez-vous à un administrateur si vous avez besoin d'une copie de vos éléments.

## Reports

reports = Rapports
report-chip = { $name } : { $count }
report-reused = Réutilisés
report-weak = Faibles
report-exposed = Exposés
report-unsecured = Non chiffrés
report-incomplete = Incomplets
report-reused-text = Identifiants qui partagent un mot de passe. Si un site le perd, les autres sont ouverts aussi.
report-weak-text = Mots de passe faciles à deviner. Les plus faibles d'abord.
report-exposed-text = Mots de passe rendus publics par une fuite de données. Les attaquants essaient ceux-là d'abord.
report-unsecured-text = Sites enregistrés avec une adresse http. Ce que vous y tapez peut être lu en chemin. Essayez https.
report-incomplete-text = Identifiants auxquels il manque de quoi se connecter ou remplir un formulaire.
report-reused-group = { $count ->
    [one] Le même mot de passe dans { $count } identifiant
   *[other] Le même mot de passe dans { $count } identifiants
}
report-exposed-count = { $count ->
    [one] Vu { $count } fois
   *[other] Vu { $count } fois
}
report-no-username = pas de nom d'utilisateur
report-no-password = pas de mot de passe
report-no-website = pas de site
report-exposed-how = Fastwarden interroge le service Have I Been Pwned. Pour chaque mot de passe, il envoie les 5 premiers caractères d'une empreinte (SHA-1), reçoit toutes les empreintes connues qui commencent ainsi, et les compare ici. Vos mots de passe et noms d'utilisateur ne sont pas envoyés.
report-search = Vérifier mes mots de passe
report-search-again = Vérifier à nouveau
report-searching = { $done } mots de passe vérifiés sur { $total }
report-partly = Fastwarden a vérifié { $done } mots de passe sur { $total }. Relancez la recherche pour les vérifier tous.
report-stop = Arrêter
report-working = Vérification de vos identifiants
report-checked = { $count ->
    [one] { $count } identifiant vérifié
   *[other] { $count } identifiants vérifiés
}
report-reused-none = Aucun mot de passe n'est utilisé deux fois
report-weak-none = Aucun mot de passe faible
report-exposed-none = Aucun de vos mots de passe n'est dans une fuite connue
report-unsecured-none = Toutes les adresses de sites sont chiffrées
report-incomplete-none = Il ne manque rien
report-two-step = Sans double authentification
report-two-step-text = Identifiants de sites qui proposent les codes d'une application d'authentification, alors que le vôtre n'en a pas.
report-two-step-how = Fastwarden télécharge une liste publique de sites sur 2fa.directory et la compare ici. Vos sites ne sont pas envoyés.
report-two-step-fetch = Télécharger la liste
report-two-step-fetching = Téléchargement de la liste
report-two-step-failed = Impossible de joindre 2fa.directory. Réessayez plus tard.
report-two-step-none = Chaque site qui propose des codes en a un
report-two-step-page = Comment l'activer
report-no-logins = Aucun identifiant à vérifier
report-no-logins-text = Les rapports examinent les mots de passe et les sites de vos identifiants. Ajoutez-en ou importez-en d'abord.

## How to get the file of each program

import-how-bitwardenjson = Dans une application Bitwarden, ouvrez Outils (ou Paramètres), Exporter le coffre, et choisissez .json, .json (chiffré) ou .zip. Un export réservé à un compte ne peut être lu que par ce compte.
import-how-bitwardencsv = Dans une application Bitwarden, ouvrez Outils (ou Paramètres), Exporter le coffre, et choisissez .csv. Les formats JSON sont plus complets.
import-how-chromium = Ouvrez le gestionnaire de mots de passe dans les paramètres du navigateur, choisissez Paramètres puis Exporter les mots de passe (Télécharger le fichier), et enregistrez le fichier CSV.
import-how-dashlanecsv = Dans l'application web Dashlane, ouvrez Mon compte, Paramètres, Exporter les données, et choisissez CSV. Importez le fichier ZIP tel quel, ou chacun des fichiers CSV qu'il contient.
import-how-firefoxcsv = Ouvrez about:logins dans Firefox, puis le menu en haut à droite, et choisissez Exporter les mots de passe.
import-how-keepass2xml = Dans KeePass 2, choisissez Fichier, Exporter, et KeePass XML (2.x). Dans KeePassXC, choisissez Base de données, Exporter, Fichier XML.
import-how-keeper = Dans le coffre web ou l'application de bureau Keeper, ouvrez Paramètres, Exporter, et choisissez .csv ou .json. Le fichier JSON est plus complet.
import-how-lastpasscsv = Dans l'extension LastPass, ouvrez Options du compte, Avancé, Exporter, ou dans le coffre web Options avancées, Exporter. Si une page de texte s'ouvre au lieu d'un téléchargement, enregistrez ce texte dans un fichier.
import-how-safaricsv = Dans Safari, choisissez Fichier, Exporter, Mots de passe. Dans l'app Mots de passe, choisissez Fichier, Exporter tous les mots de passe vers un fichier.
import-how-1password1pux = Dans 1Password 8 pour ordinateur, choisissez Fichier, Exporter, votre compte, et le format 1PUX.
import-how-1password1pif = Dans 1Password 6 ou 7, choisissez Fichier, Exporter, Tous les éléments, et le format 1Password Interchange. Le fichier est data.1pif, dans le dossier créé.
import-how-1password-old = Dans 1Password 6 ou 7, sélectionnez tous les éléments, puis choisissez Fichier, Exporter, Éléments sélectionnés, et le format CSV avec tous les champs.
import-how-ascendocsv = Dans DataVault, choisissez Outils, Exporter, et CSV.
import-how-avastcsv = Dans Avast Passwords, ouvrez Paramètres, Importer/Exporter, et exportez en CSV.
import-how-avastjson = Dans Avast Passwords, ouvrez Paramètres, Importer/Exporter, et exportez en JSON.
import-how-aviracsv = Dans le tableau de bord web d'Avira Password Manager, ouvrez Paramètres et exportez vos mots de passe.
import-how-blackberrycsv = Dans Password Keeper, ouvrez Paramètres, Importer / Exporter, et exportez un fichier non chiffré.
import-how-blurcsv = Dans le tableau de bord Blur, ouvrez Paramètres, Exporter les données, et choisissez Comptes.
import-how-buttercupcsv = Dans Buttercup pour ordinateur, déverrouillez le coffre et choisissez Coffre, Exporter, CSV.
import-how-clipperzhtml = Dans Clipperz, ouvrez Données, Exporter, et téléchargez le fichier HTML et JSON.
import-how-codebookcsv = Dans Codebook pour ordinateur, choisissez Fichier, Tout exporter, et le format CSV.
import-how-dashlanejson = Dans une ancienne application de bureau Dashlane, choisissez Fichier, Exporter, Archive non sécurisée (lisible) au format JSON.
import-how-delineacsv = Dans Secret Server, ouvrez Administration, Exporter / Importer, et exportez en CSV avec les chemins des dossiers.
import-how-delineaxml = Dans Secret Server, ouvrez Administration, Exporter / Importer, et exportez en XML.
import-how-encryptrcsv = Dans Encryptr 2.1 ou plus récent, ouvrez Paramètres et choisissez Exporter.
import-how-enpasscsv = Dans Enpass pour ordinateur, choisissez Fichier, Exporter, et le format CSV. Le format JSON est plus complet.
import-how-enpassjson = Dans Enpass 6 pour ordinateur, choisissez Fichier, Exporter, et le format JSON.
import-how-fsecurefsk = Dans F-Secure KEY, ouvrez Paramètres, Exporter les mots de passe.
import-how-gnomejson = Installez python-keyring et python-gnomekeyring, puis écrivez le trousseau de session dans un fichier JSON avec un script. Seuls les mots de passe web sont importés.
import-how-kasperskytxt = Dans Kaspersky Password Manager, ouvrez Paramètres, Importer/Exporter, et exportez dans un fichier texte.
import-how-keepasskdbx = Choisissez le fichier de la base lui-même, et donnez son mot de passe, son fichier clé, ou les deux.
import-how-keepassxcsv = Dans KeePassX ou KeePassXC, choisissez Base de données, Exporter, et CSV.
import-how-keepercsv = Dans Keeper, ouvrez Paramètres, Exporter, et choisissez .csv.
import-how-keeperjson = Dans Keeper, ouvrez Paramètres, Exporter, et choisissez .json.
import-how-logmeoncecsv = Dans le tableau de bord LogMeOnce, ouvrez le menu et choisissez Exporter, puis CSV.
import-how-meldiumcsv = Dans le coffre web Meldium, ouvrez Paramètres et exportez vos données.
import-how-msecurecsv = Dans mSecure pour ordinateur, choisissez Fichier, Exporter, Fichier CSV.
import-how-mykicsv = Dans l'application de bureau Myki, choisissez Exporter les données. Importez chacun de ses fichiers CSV.
import-how-netwrixpasswordsecure = Dans Netwrix Password Secure, sélectionnez les mots de passe et exportez-les en CSV.
import-how-nordpasscsv = Dans NordPass pour ordinateur, ouvrez Paramètres, Exporter les éléments, et choisissez le fichier CSV non chiffré.
import-how-padlockcsv = Dans Padlock, ouvrez Paramètres, Exporter les données, et choisissez CSV.
import-how-passboltcsv = Dans Passbolt, sélectionnez les mots de passe, choisissez Exporter, et le format csv (lastpass).
import-how-passkeepcsv = Dans PassKeep, ouvrez Paramètres et exportez en CSV.
import-how-passkyjson = Dans Passky, ouvrez Importer et exporter, Exporter, et choisissez Passky sans chiffrement.
import-how-passmanjson = Dans Passman, ouvrez Paramètres, Exporter les identifiants, et choisissez JSON.
import-how-passpackcsv = Dans Passpack, ouvrez Paramètres, Exporter, et enregistrez les valeurs séparées par des virgules dans un fichier.
import-how-passwordagentcsv = Dans Password Agent, choisissez Fichier, Exporter, et CSV.
import-how-passwordbossjson = Dans Password Boss pour ordinateur, choisissez Fichier, Exporter les données, Password Boss JSON, non chiffré.
import-how-passworddepot17xml = Dans Password Depot 17, choisissez Outils, Exporter, et XML sans chiffrement.
import-how-passworddragonxml = Dans Password Dragon, choisissez Fichier, Exporter, Vers XML, avec toutes les lignes et toutes les colonnes.
import-how-pwsafexml = Dans Password Safe, choisissez Fichier, Exporter vers, Format XML.
import-how-passwordxpcsv = Dans Password XP, choisissez Fichier, Exporter, et CSV avec une ligne d'en-tête.
import-how-passwordwallettxt = Dans PasswordWallet, choisissez Fichier, Exporter, Entrées visibles vers un fichier texte, et laissez le format tel quel.
import-how-protonpass = Dans l'extension ou l'application web Proton Pass, ouvrez Paramètres, Exporter, et choisissez le format ZIP, pas celui chiffré avec PGP.
import-how-psonojson = Dans le client web Psono, ouvrez Autre, Exporter, et choisissez JSON.
import-how-remembearcsv = Dans RememBear pour ordinateur, ouvrez Paramètres et choisissez Exporter, puis CSV.
import-how-roboformcsv = Dans RoboForm, ouvrez Options, Compte et données, Exporter, et choisissez CSV.
import-how-safeincloudxml = Dans SafeInCloud pour ordinateur, choisissez Fichier, Exporter, En XML.
import-how-saferpasscsv = Dans l'extension SaferPass, ouvrez Paramètres et choisissez Exporter.
import-how-securesafecsv = Dans SecureSafe, ouvrez les paramètres et exportez les mots de passe en CSV.
import-how-splashidcsv = Dans SplashID pour ordinateur, choisissez Fichier, Exporter, et CSV.
import-how-stickypasswordxml = Dans Sticky Password pour ordinateur, choisissez Menu, Exporter, Tout exporter, et le format XML non chiffré.
import-how-truekeycsv = Dans l'application True Key, ouvrez Paramètres de l'application, Exporter les données, et continuez jusqu'au fichier CSV.
import-how-upmcsv = Dans Universal Password Manager, choisissez Base de données, Exporter.
import-how-yoticsv = Dans Yoti Password Manager, ouvrez les paramètres et choisissez Exporter.
import-how-zohovaultcsv = Dans Zoho Vault, ouvrez Outils (ou Paramètres), Exporter les secrets, et choisissez le format CSV général.
