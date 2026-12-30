# L'éditeur et le générateur. Les mêmes clés que dans en/editor.ftl.

editor-discard-title = Abandonner vos modifications ?
editor-discard-text = Ce que vous avez modifié dans cet élément n'est pas enregistré.
editor-discard = Abandonner

## Générateur

generator = Générateur
generate-password = Générer un mot de passe
generate-username = Générer un nom d'utilisateur
generate-again = En générer un autre
passphrase = Phrase de passe
copy-passphrase = Copier la phrase de passe
copied = Copié
use-password-value = Utiliser ce mot de passe
use-passphrase = Utiliser cette phrase de passe
use-username = Utiliser ce nom d'utilisateur
length = Longueur
fewer = Moins
more = Plus
generator-uppercase = Majuscules (A à Z)
generator-lowercase = Minuscules (a à z)
generator-numbers = Chiffres (0 à 9)
generator-special = Symboles (!@#$%^&*)
generator-min-numbers = Chiffres, au moins
generator-min-special = Symboles, au moins
generator-avoid-ambiguous = Exclure I, l, 1, O et 0
generator-words = Mots
generator-separator = Entre les mots
generator-capitalize = Une majuscule à chaque mot
generator-word-number = Ajouter un chiffre à un mot
generator-capitalize-word = Commencer par une majuscule
generator-digits = Ajouter des chiffres à la fin
generator-limited = Votre organisation fixe des limites ici.
generator-nothing = Rien à afficher pour l'instant
generator-type = Type
username-word = Mot au hasard
username-plus = E-mail avec un plus
username-catch-all = Domaine attrape-tout
username-subdomain = E-mail avec un sous-domaine
username-forwarded = Service de redirection
plus-address-help = Ajoute un plus et un texte au hasard avant le @. La plupart des fournisseurs livrent dans la même boîte.
subdomain-help = Ajoute un sous-domaine au hasard après le @. Votre fournisseur doit le permettre.
domain = Domaine
catch-all-help = Un de vos domaines qui accepte le courrier de n'importe quel nom.
tag-random = Texte au hasard
tag-website = Nom du site
generator-needs-email = Saisissez votre adresse e-mail.
generator-needs-domain = Saisissez un domaine.
forwarder-service = Service
token = Jeton d'API
token-help = Dans vos réglages { $service }. Fastwarden le garde chiffré sur cet appareil.
token-stored = Le jeton d'API est enregistré
token-forget = Retirer le jeton
alias-domain-help = Un de vos domaines chez ce service.
alias-create = Créer une adresse
alias-not-yet = Aucune adresse créée pour l'instant
forwarder-server = Adresse du serveur
forwarder-server-help = Laissez vide pour { $server }.
forwarder-needs-token = Saisissez le jeton d'API du service.
forwarder-unreachable = { $service } est injoignable. Vérifiez votre connexion, puis réessayez.
forwarder-rejected = Le service a refusé le jeton d'API.
forwarder-refused = Réponse du service : { $reason }
forwarder-unreadable = Fastwarden ne comprend pas la réponse du service.
generator-history = Historique
generator-history-empty = Ce que vous générez et copiez est gardé ici, chiffré sur cet appareil.
generator-copy-past = Copier cette valeur
generator-clear = Effacer l'historique
generator-clear-title = Effacer l'historique ?
generator-clear-text = Les valeurs que vous n'avez enregistrées nulle part ailleurs seront perdues.

## Fichiers

file-progress = { $percent } % sur { $size }

## Ajouter et modifier

new = Nouveau
new-item = Nouvel élément
new-forbidden = Votre organisation ne vous permet pas d'ajouter ce type d'élément.
edit = Modifier
clone = Dupliquer
copy-of = { $name } (copie)
new-login = Nouvel identifiant
new-card = Nouvelle carte
new-identity = Nouvelle identité
new-note = Nouvelle note
new-ssh-key = Nouvelle clé SSH
new-bank-account = Nouveau compte bancaire
new-license = Nouveau permis de conduire
new-passport = Nouveau passeport
edit-login = Modifier l'identifiant
edit-card = Modifier la carte
edit-identity = Modifier l'identité
edit-note = Modifier la note
edit-ssh-key = Modifier la clé SSH
edit-bank-account = Modifier le compte bancaire
edit-license = Modifier le permis de conduire
edit-passport = Modifier le passeport
save-login = Enregistrer l'identifiant
save-card = Enregistrer la carte
save-identity = Enregistrer l'identité
save-note = Enregistrer la note
save-ssh-key = Enregistrer la clé SSH
save-bank-account = Enregistrer le compte
save-license = Enregistrer le permis
save-passport = Enregistrer le passeport
item-saved = Enregistré
editor-close = Fermer le formulaire
conflict-text = Cet élément a été modifié sur un autre appareil pendant que vous le modifiiez. Vos modifications sont toujours là.
conflict-keep = Garder mes modifications
conflict-load = Charger la version récente
copy-left-behind = Les clés d'accès et les fichiers ne sont pas copiés.

## Les champs d'un élément

item-name = Nom
folder = Dossier
owner-fixed = Un élément qui appartient à une organisation y reste.
collections-fixed = Vous ne pouvez pas changer les collections de cet élément.
not-set = Non renseigné
brand-other = Autre
totp-key = Clé d'authentification
totp-help = La clé ou l'adresse otpauth:// affichée par le site quand vous activez la connexion en deux étapes.
totp-paste = Coller depuis le presse-papiers
totp-not-in-clipboard = Le presse-papiers ne contient pas de clé d'authentification.
expires-month = Expire en
expires-year = Année d'expiration
name-title = Civilité
first-name = Prénom
middle-name = Deuxième prénom
last-name = Nom de famille
address-line = Adresse, ligne { $number }
postal-code = Code postal
city = Ville
state = État ou région
country = Pays
date-help = Année, mois, jour, comme 1990-12-31
protection = Protection
reprompt-option = Demander le mot de passe maître avant d'afficher ou d'utiliser cet élément

## Problèmes

item-needs-name = Saisissez un nom.
totp-invalid = Cette clé d'authentification n'est pas valide.
date-invalid = Saisissez une date comme 1990-12-31.
year-invalid = Saisissez une année à quatre chiffres.
key-missing = Générez une clé ou importez-en une.
owner-forbidden = Votre organisation exige qu'une organisation soit propriétaire.
field-needs-name = Saisissez un nom pour le champ.

## Sites web et clés d'accès

add-website = Ajouter un site web
move-up = Monter
move-down = Descendre
match-rule = Remplir sur
match-shown = Remplit sur : { $rule }
match-default = Par défaut
match-domain = Même domaine
match-host = Même hôte
match-starts = Adresses qui commencent ainsi
match-exact = Cette adresse exacte
match-expression = Expression régulière
match-never = Jamais
match-starts-risk = L'adresse d'un autre site peut commencer de la même façon, et il recevrait votre mot de passe. Terminez l'adresse par une barre oblique après le domaine.
match-expression-risk = Une expression trop large donne votre mot de passe à d'autres sites.
autofill-page-load = Remplir au chargement de la page
autofill-default = Par défaut
autofill-help = Pour l'extension de navigateur.
passkeys = Clés d'accès
passkey-remove = Supprimer la clé d'accès

## Clés SSH

key-text = Cet élément n'a pas encore de clé.
key-generate = Générer une clé
key-paste = Coller une clé
key-file = Ouvrir un fichier de clé
key-import = Importer la clé
key-invalid = Ce n'est pas une clé SSH privée.
key-unsupported = Fastwarden ne prend pas en charge ce type de clé.
key-unreadable = Le fichier est illisible.
key-passphrase = Phrase secrète de la clé
key-passphrase-title = Cette clé a une phrase secrète
key-passphrase-text = Fastwarden en a besoin une fois, pour lire la clé. La clé est ensuite stockée sans elle dans votre coffre.
key-passphrase-needed = Saisissez la phrase secrète de la clé.
key-passphrase-wrong = Cette phrase secrète est incorrecte.

## Champs personnalisés

add-field = Ajouter un champ
field-name = Nom du champ
field-text = Texte
field-hidden = Texte masqué
field-checkbox = Case à cocher
field-linked = Champ lié
field-on = Activé
field-off = Désactivé

## Pièces jointes

add-file = Ajouter un fichier
files-save-first = Enregistrez d'abord l'élément, puis ajoutez-y des fichiers.
files-at-once = Les fichiers sont ajoutés et supprimés tout de suite, sans enregistrer l'élément.
file-sending = Envoi, { $percent } %
file-sending-stop = Annuler l'envoi
file-added = Fichier ajouté
file-delete = Supprimer le fichier
file-delete-title = Supprimer { $file } ?
file-deleted = Fichier supprimé
