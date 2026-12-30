# Français. Les mêmes clés que en.ftl, un test le vérifie.
# Court et simple. Les boutons disent ce qu'ils font.

app-name = Fastwarden
close = Fermer
cancel = Annuler
continue = Continuer
show = Afficher
hide = Masquer
yes = Oui
no = Non
optional = Facultatif
no-name = Sans nom
unlock = Déverrouiller
restore = Restaurer
rename = Renommer

## Dates et tailles

month-1 = janvier
month-2 = février
month-3 = mars
month-4 = avril
month-5 = mai
month-6 = juin
month-7 = juillet
month-8 = août
month-9 = septembre
month-10 = octobre
month-11 = novembre
month-12 = décembre
date = { $day } { $month } { $year }
date-time = { $date }, { $time }
ago-now = à l'instant
ago-minutes = il y a { $count } min
ago-hours = il y a { $count } h
size-bytes = { $count } o
size-kilobytes = { $count } ko
size-megabytes = { $size } Mo

## Erreurs

error-network = Le serveur est injoignable. Vérifiez votre connexion, puis réessayez.
error-server = Le serveur a répondu par l'erreur { $status }. Réessayez dans un instant.
error-too-many = Le serveur a reçu trop de demandes. Attendez une minute, puis réessayez.
error-wrong-login = L'adresse e-mail ou le mot de passe maître est incorrect.
error-wrong-code = Ce code est faux ou périmé. Entrez le plus récent.
error-new-device = Le serveur ne connaît pas encore cet appareil. Connectez-vous une fois avec votre mot de passe maître.
error-wrong-password = Le mot de passe maître est incorrect.
error-wrong-pin = { $count ->
    [one] Le code PIN est incorrect. Il reste un essai.
   *[other] Le code PIN est incorrect. Il reste { $count } essais.
}
error-pin-off = Trop de codes PIN incorrects. Utilisez votre mot de passe maître.
error-locked = Le coffre est verrouillé. Déverrouillez-le, puis réessayez.
error-signed-out = Vous êtes déconnecté. Connectez-vous à nouveau.
error-not-found = Cet élément n'existe plus.
error-premium = Le serveur demande un abonnement premium pour cela.
error-policy = Votre organisation ne le permet pas : { $policy }
error-conflict = Cet élément a été modifié sur un autre appareil. Synchronisez, puis réessayez.
error-crypto = Ces données n'ont pas pu être déchiffrées.
error-device-key = Le serveur a changé la clé de l'autre appareil après l'affichage de son empreinte. Rien n'a été envoyé. Refusez cette demande et prévenez la personne qui gère le serveur.
error-weaker-password = Le serveur demande une protection de votre mot de passe maître plus faible qu'avant. Votre mot de passe n'a pas été envoyé. Contactez la personne qui gère le serveur avant de vous connecter.
error-older-keys = Le serveur a envoyé des clés de compte plus anciennes qu'avant. Le coffre reste fermé. Prévenez la personne qui gère le serveur.
error-unconfirmed = La liste des personnes qui recevront la nouvelle clé a changé. Rien n'a été envoyé. Comparez à nouveau les empreintes.
error-redirected = Le serveur renvoie les demandes vers { $target }. Fastwarden ne suit pas, pour protéger votre mot de passe. Si vous faites confiance à cette adresse, saisissez-la comme adresse du serveur.
error-invalid = Cela n'a pas fonctionné : { $reason }
refusal-file-too-large = Le fichier dépasse 500 Mo.
refusal-file-empty = Le fichier est vide.
refusal-file-only = Seul un fichier peut être envoyé, pas un dossier.
refusal-file-changed = Le fichier a changé pendant la lecture. Réessayez.
refusal-file-name = Le nom du fichier est inutilisable. Renommez-le, puis réessayez.
refusal-file-exists = Un fichier porte déjà ce nom. Choisissez-en un autre.
refusal-pin-short = Le code PIN doit contenir au moins 4 caractères.
refusal-pin-unset = Le déverrouillage par code PIN est désactivé. Utilisez votre mot de passe maître.
refusal-keyring-empty = Le trousseau du système n'a plus la clé. Utilisez votre mot de passe maître.
refusal-no-password = Ce compte n'a pas de mot de passe maître.
refusal-read-only = Vous pouvez lire cet élément, mais pas le modifier.
refusal-broken-item = Cet élément n'a pas pu être déchiffré, il ne peut donc pas être enregistré.
refusal-broken-lost = Un élément ne peut pas être déchiffré et serait perdu. Supprimez-le d'abord.
refusal-same-id = Ce compte existe déjà avec une autre adresse de serveur. Retirez-le d'abord de Fastwarden.
refusal-device-refused = L'autre appareil a refusé la demande.
refusal-device-no-key = L'autre appareil a accepté sans envoyer la clé. Réessayez.
error-storage = Les fichiers de Fastwarden n'ont pas pu être lus ou écrits : { $reason }
error-cancelled = Annulé.
failed-title = Fastwarden n'a pas pu démarrer
failed-hint = { $reason }. Vérifiez que votre utilisateur en est propriétaire, puis relancez Fastwarden.

## Connexion

signin-title = Connexion
email = Adresse e-mail
email-invalid = Saisissez votre adresse e-mail.
remember-email = Retenir mon adresse e-mail
signin-sso = Utiliser l'authentification unique
password-title = Saisissez votre mot de passe maître
master-password = Mot de passe maître
password-missing = Saisissez votre mot de passe maître.
signin-action = Se connecter
signin-device = Se connecter avec un autre appareil
forgot-password = Recevoir l'indice du mot de passe
change-account = Changer
cancel-signin = Annuler la connexion
create-account = Créer un compte
back-to-signin = Retour à la connexion
back-to-vault = Retour
signed-in-accounts = Vos comptes
forget-account = Retirer le compte
forget-title = Retirer ce compte ?
forget-text = Fastwarden oublie { $email } et ses réglages sur cet appareil. Votre coffre reste sur le serveur.
signed-out-by-server = Le serveur a déconnecté { $email }. Connectez-vous à nouveau.
signed-out-here = Fastwarden a déconnecté { $email }, à cause des paramètres de sécurité de ce compte. Connectez-vous à nouveau pour ouvrir son coffre.

server = Serveur
server-us = Bitwarden, États-Unis
server-eu = Bitwarden, Union européenne
server-own = Votre propre serveur Vaultwarden ou Bitwarden
self-hosted = Serveur auto-hébergé
server-url = Adresse du serveur
server-url-help = L'adresse avec laquelle vous ouvrez le coffre web.
server-exposed = Cette adresse commence par http, donc rien ne chiffre la connexion. D'autres personnes sur le réseau peuvent la lire et prendre le contrôle de votre session. Utilisez https si possible.
server-more = Définir l'adresse de chaque service
server-fewer = Masquer les services
server-web-vault = Coffre web
server-api = API
server-identity = Identité
server-icons = Icônes
server-notifications = Notifications
server-save = Utiliser ce serveur
server-not-an-address = Ce n'est pas une adresse web.
server-missing = Saisissez l'adresse du serveur, ou au moins celles de l'API et de l'identité.

verification-code = Code de vérification
recovery-code = Code de récupération
yubikey-code = Code YubiKey
code-missing = Saisissez le code.
code-sent = Un nouveau code est en route.
send-again = Renvoyer
two-step-remember = Ne plus demander sur cet appareil pendant 30 jours
other-methods = Autres méthodes
open-browser = Ouvrir le navigateur
open-browser-again = Rouvrir le navigateur
browser-opened = Continuez dans votre navigateur. Fastwarden reprend quand vous avez terminé.
method-authenticator = Application d'authentification
method-email = E-mail
method-yubikey = Code YubiKey
method-duo = Duo
method-duo-organization = Duo, de votre organisation
method-webauthn = Clé de sécurité
method-recovery = Code de récupération
text-authenticator = Saisissez le code à 6 chiffres de votre application d'authentification.
text-email-to = Saisissez le code envoyé à { $address }.
text-email = Saisissez le code envoyé à votre adresse e-mail.
text-yubikey = Placez le curseur dans le champ, puis touchez votre YubiKey.
text-duo = Duo s'ouvre dans votre navigateur.
text-webauthn = Votre navigateur demande la clé de sécurité.
text-recovery = Un code de récupération désactive la vérification en deux étapes de votre compte.

new-device-title = Est-ce bien vous ?
new-device-text = Cet appareil est nouveau. Saisissez le code envoyé à { $email }.
decrypt-title = Confirmez que c'est vous
decrypt-text = Vous êtes connecté. Il manque encore à cet appareil la clé de votre coffre.
decrypt-new-user = Vous êtes connecté. Rejoignez d'abord votre organisation dans le coffre web.
decrypt-device = Approuver depuis un autre appareil
decrypt-admin = Demander à un administrateur
decrypt-password = Utiliser le mot de passe maître
trust-device = Faire confiance à cet appareil
wait-title = En attente d'approbation
wait-device-text = Ouvrez Bitwarden sur un autre appareil et approuvez celui-ci. Vérifiez qu'il affiche la même phrase.
wait-admin-text = Un administrateur de votre organisation doit approuver. Vous pouvez fermer Fastwarden et revenir.
fingerprint-phrase = Phrase d'empreinte
wait-status = En attente d'une réponse
browser-title = Continuez dans votre navigateur
link-failed = Le navigateur a signalé un échec. Ouvrez la page à nouveau, ou connectez-vous autrement.
link-refused = Fastwarden n'attendait pas ce lien et l'a ignoré. Si vous étiez en train de vous connecter, recommencez ici.
browser-text = Fastwarden reprend tout seul une fois que vous y êtes connecté.
sso-title = Authentification unique
sso-text = La page de connexion de votre organisation s'ouvre dans le navigateur.
sso-identifier = Identifiant de l'organisation
sso-missing = Saisissez l'identifiant donné par votre organisation.
connector-title = Est-ce le serveur de votre organisation ?
connector-text = Il détiendra la clé de votre coffre. Si vous ne connaissez pas cette adresse, annulez et demandez à votre administrateur.
connector-action = Faire confiance à ce serveur

hint-title = Indice du mot de passe
hint-text = L'indice que vous avez écrit arrive par e-mail.
hint-action = Envoyer l'indice
hint-sent-title = Consultez vos e-mails
hint-sent-text = S'il existe un compte avec cette adresse, son indice est en route.

register-title = Créer un compte
your-name = Nom
register-mailed-title = Consultez vos e-mails
register-mailed-text = Ouvrez le lien envoyé à { $email } pour terminer. Connectez-vous ensuite ici.
register-password-title = Choisissez un mot de passe maître
register-password-text = Il ouvre votre coffre. Personne ne peut le récupérer pour vous, pas même le serveur.
registered-title = Votre compte est prêt
registered-text = Connectez-vous avec votre nouveau mot de passe maître.
new-master-password = Nouveau mot de passe maître
current-password = Mot de passe maître actuel
repeat-password = Répétez le mot de passe maître
password-hint = Indice
password-hint-help = Facultatif. Le serveur peut le lire, n'y écrivez donc pas le mot de passe.
password-length = Au moins { $count } caractères
password-short = Utilisez au moins { $count } caractères.
passwords-differ = Les deux mots de passe sont différents.
hint-is-password = L'indice ne doit pas être le mot de passe.
password-needs-upper = Votre organisation demande une majuscule.
password-needs-lower = Votre organisation demande une minuscule.
password-needs-number = Votre organisation demande un chiffre.
password-needs-special = Votre organisation demande un caractère parmi !@#$%^&*
password-weak-for-policy = Votre organisation demande un mot de passe plus robuste.
strength-very-weak = Très faible
strength-weak = Faible
strength-fair = Moyen
strength-good = Bon
strength-strong = Robuste
set-password-title = Choisissez un mot de passe maître
set-password-text = { $organization } en demande un à ses membres.
set-password-action = Enregistrer le mot de passe maître
change-password-title = Changez votre mot de passe maître
change-password-reset = Un administrateur a réinitialisé votre mot de passe maître. Choisissez-en un nouveau pour continuer.
change-password-policy = Votre mot de passe maître est plus faible que ce que votre organisation permet.
change-password-action = Changer le mot de passe maître

## Verrouillé

locked-title = Votre coffre est verrouillé
pin = Code PIN
pin-missing = Saisissez votre code PIN.
use-password = Utiliser le mot de passe maître
use-pin = Utiliser le code PIN
unlock-system = Mot de passe du système
system-denied = Le système a refusé. Réessayez ou utilisez le mot de passe maître.
system-unavailable = Le système ne peut pas vous interroger pour l'instant. Utilisez le mot de passe maître.
system-waiting = En attente du système
other-accounts = Autres comptes

## Comptes

account-menu = Compte de { $name }
accounts = Comptes
account-unlocked = { $server }, déverrouillé
account-locked = { $server }, verrouillé
account-signed-out = { $server }, déconnecté
add-account = Ajouter un compte
lock-now = Verrouiller
lock-all = Verrouiller tous les comptes
sign-out = Se déconnecter
sign-out-title = Se déconnecter ?
sign-out-text = Pour revenir, { $email } devra saisir le mot de passe maître et la seconde étape éventuelle.

## Barre latérale

all-items = Tous les éléments
favorites = Favoris
logins = Identifiants
cards = Cartes
identities = Identités
notes = Notes
ssh-keys = Clés SSH
bank-accounts = Comptes bancaires
licenses = Permis de conduire
passports = Passeports
archive = Archives
trash = Corbeille
folders = Dossiers
no-folder = Aucun dossier
organizations = Organisations
organization-disabled = { $name } (suspendue)
expand = Déplier
collapse = Replier
show-sidebar = Afficher la barre latérale
hide-sidebar = Masquer la barre latérale
sync-now = Synchroniser
syncing = Synchronisation
synced = Votre coffre est à jour
synced-when = Synchronisé { $when }
never-synced = Pas encore synchronisé
offline = Hors ligne
offline-since = Hors ligne, synchronisé { $when }
sync-failed = La dernière synchronisation a échoué

## Liste

search-vault = Rechercher dans le coffre
clear-search = Effacer la recherche
loading-vault = Ouverture de votre coffre
chip-owner = Propriétaire
chip-folder = Dossier
chip-type = Type
chip-sort-default = Trier
chip-sort = Tri : { $order }
all-owners = Tous les propriétaires
all-folders = Tous les dossiers
all-types = Tous les types
my-vault = Mon coffre
clear-filters = Effacer
sort-relevance = pertinence
sort-name = nom, A à Z
sort-name-descending = nom, Z à A
sort-changed = modifié récemment
sort-unchanged = inchangé depuis longtemps
sort-newest = plus récent
sort-oldest = plus ancien
more-actions = Plus d'actions
selected = { $count ->
    [one] { $count } sélectionné
   *[other] { $count } sélectionnés
}
clear-selection = Effacer la sélection
broken-short = Impossible à déchiffrer

no-match = Aucun résultat
no-match-text = Rien ici ne correspond à « { $query } ».
no-match-filters = Aucun élément ne répond à tous les filtres.
show-everything = Effacer la recherche et les filtres
show-all-items = Afficher tous les éléments
empty-vault = Votre coffre est vide
empty-vault-text = Créez un élément avec Nouveau, ou apportez vos mots de passe d'un navigateur ou d'un autre programme.
empty-vault-import = Importer des mots de passe
empty-trash = La corbeille est vide
empty-trash-text = Les éléments supprimés restent ici 30 jours.
empty-archive = Rien dans les archives
empty-archive-text = Archivez un élément pour le garder sans le voir dans les listes ni le remplissage automatique.
empty-favorites = Pas encore de favoris
empty-favorites-text = Utilisez l'étoile d'un élément pour le garder ici.
empty-kind = Rien de ce type
empty-kind-text = Votre coffre ne contient aucun élément de ce type.
empty-folder = Ce dossier est vide
empty-folder-text = Utilisez « Déplacer dans un dossier » dans le menu d'un élément pour le remplir.
empty-collection = Rien ici
empty-collection-text = Les éléments que les membres attribuent à cette collection apparaissent ici.

## Actions

copy-username = Copier le nom d'utilisateur
copy-password = Copier le mot de passe
copy-code = Copier le code à usage unique
copy-card-number = Copier le numéro de carte
copy-security-code = Copier le code de sécurité
copy-email = Copier l'e-mail
copy-phone = Copier le téléphone
copy-notes = Copier les notes
copy-public-key = Copier la clé publique
copy-fingerprint = Copier l'empreinte
copy-account-number = Copier le numéro de compte
copy-iban = Copier l'IBAN
copy-license-number = Copier le numéro de permis
copy-passport-number = Copier le numéro de passeport
copy-value = Copier : { $field }
copied-username = Nom d'utilisateur copié
copied-password = Mot de passe copié
copied-code = Code à usage unique copié
copied-card-number = Numéro de carte copié
copied-security-code = Code de sécurité copié
copied-email = E-mail copié
copied-phone = Téléphone copié
copied-notes = Notes copiées
copied-public-key = Clé publique copiée
copied-fingerprint = Empreinte copiée
copied-account-number = Numéro de compte copié
copied-iban = IBAN copié
copied-license-number = Numéro de permis copié
copied-passport-number = Numéro de passeport copié
code-unreadable = La clé d'authentification de cet élément n'est pas valide.
open-website = Ouvrir le site
favorite = Ajouter aux favoris
unfavorite = Retirer des favoris
move-to-folder = Déplacer dans un dossier
moved-to = Déplacé dans { $folder }
moved-out = Retiré du dossier
archive-action = Archiver
unarchive = Sortir des archives
archived = { $count ->
    [one] Élément archivé
   *[other] { $count } éléments archivés
}
unarchived = { $count ->
    [one] Élément sorti des archives
   *[other] { $count } éléments sortis des archives
}
trash-action = Mettre à la corbeille
trashed = { $count ->
    [one] Élément mis à la corbeille
   *[other] { $count } éléments mis à la corbeille
}
restored = { $count ->
    [one] Élément restauré
   *[other] { $count } éléments restaurés
}
delete-forever = Supprimer définitivement
delete-one-title = Supprimer définitivement { $name } ?
delete-title = { $count ->
    [one] Supprimer définitivement cet élément ?
   *[other] Supprimer définitivement { $count } éléments ?
}
delete-text = Cette action est irréversible.
deleted = { $count ->
    [one] Élément supprimé
   *[other] { $count } éléments supprimés
}

assign = Attribuer à des collections
assign-title = { $count ->
    [one] Attribuer l'élément à des collections
   *[other] Attribuer { $count } éléments à des collections
}
change-collections = Changer les collections
assign-text = { $organization } en devient propriétaire. Ses membres qui ont accès à une collection voient ce qu'elle contient. Cette action est irréversible.
owner = Propriétaire
collections = Collections
no-collections = Vous ne pouvez ajouter d'éléments à aucune collection de cette organisation.
assign-needs-one = Choisissez au moins une collection.
assign-action = Attribuer
assigned = Collections enregistrées

new-folder = Nouveau dossier
create-folder = Créer le dossier
rename-folder = Renommer le dossier
folder-name = Nom
folder-help = Utilisez / pour le placer dans un autre dossier : Travail/Serveurs
folder-needs-name = Donnez un nom au dossier.
folder-saved = Dossier enregistré
delete-folder = Supprimer le dossier
delete-folder-title = Supprimer le dossier { $folder } ?
delete-folder-text = Ses éléments restent dans votre coffre, sans dossier.
folder-deleted = Dossier supprimé

reprompt-title = Confirmez votre mot de passe maître
reprompt-text = Cet élément demande une confirmation avant l'usage de ses secrets.

## Élément

back-to-list = Retour à la liste
close-item = Fermer
kind-login = Identifiant
kind-card = Carte
kind-identity = Identité
kind-note = Note
kind-ssh-key = Clé SSH
kind-bank-account = Compte bancaire
kind-license = Permis de conduire
kind-passport = Passeport
broken-title = Cet élément est impossible à déchiffrer
broken-text = Sa clé manque ou est abîmée. Il s'ouvre peut-être sur un autre appareil. Ici, vous pouvez seulement le supprimer.

group-login = Informations de connexion
group-websites = Sites web
group-card = Informations de la carte
group-personal = Informations personnelles
group-identification = Identification
group-contact = Coordonnées
group-ssh = Clé
group-bank = Informations du compte
group-license = Informations du permis
group-passport = Informations du passeport
group-notes = Notes
group-custom = Champs personnalisés
group-attachments = Pièces jointes

username = Nom d'utilisateur
password = Mot de passe
totp = Code à usage unique
passkey = Clé d'accès
passkey-created = Créée le { $date }
website = Site web
website-number = Site web { $number }
insecure-website = Cette adresse n'est pas chiffrée (http).
weak-password = Mot de passe faible
check-breach = Chercher ce mot de passe dans les fuites de données connues
breach-none = Absent des fuites de données connues
breach-found = { $count ->
    [one] Trouvé une fois dans des fuites de données. Changez-le.
   *[other] Trouvé { $count } fois dans des fuites de données. Changez-le.
}
withheld = Masqué par votre organisation
notes-label = Texte
linked-missing = Lié à un champ qui n'existe pas

cardholder = Nom sur la carte
card-number = Numéro
card-brand = Marque
card-expires = Expire
security-code = Code de sécurité
full-name = Nom
company = Société
ssn = Numéro de sécurité sociale
passport-number = Numéro de passeport
license-number = Numéro de permis
phone = Téléphone
address = Adresse
private-key = Clé privée
public-key = Clé publique
fingerprint = Empreinte
bank-name = Banque
name-on-account = Titulaire du compte
account-type = Type de compte
bank-checking = Compte courant
bank-savings = Épargne
bank-certificate = Dépôt à terme
bank-credit-line = Ligne de crédit
bank-investment = Investissement ou courtage
bank-money-market = Marché monétaire
bank-other = Autre
account-number = Numéro de compte
routing-number = Code banque
branch-number = Code guichet
swift-code = Code SWIFT
iban = IBAN
bank-phone = Téléphone de la banque
birth-date = Date de naissance
license-class = Catégorie
issuing-country = Pays de délivrance
issuing-state = Région de délivrance
issuing-authority = Autorité de délivrance
issue-date = Délivré le
expiration-date = Expire le
surname = Nom de famille
given-names = Prénoms
sex = Sexe
birth-place = Lieu de naissance
nationality = Nationalité
passport-type = Type
national-id = Numéro d'identification national

save-file = Enregistrer le fichier
file-saved = Fichier enregistré
save-file-stop = Annuler le téléchargement
no-file-dialog = Aucune boîte de dialogue de fichiers n'est disponible. Installez un portail, par exemple xdg-desktop-portal-gtk.
created = Créé
changed = Dernière modification
password-changed = Mot de passe changé
archived-on = Archivé
deleted-on = Supprimé
password-history = Historique des mots de passe
password-history-count = Historique des mots de passe ({ $count })
