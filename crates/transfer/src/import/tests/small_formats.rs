use super::*;

const EXAMPLE: &str = "login Example | user=ada | pass=pw | uri=https://example.com";

#[test]
fn tables_with_named_columns() {
    for (format, file, expected) in [
        (
            "avastcsv",
            "name,web,login,password\nExample,https://example.com,ada,pw\n",
            EXAMPLE,
        ),
        (
            "aviracsv",
            "name,website,username,secondary_username,password\nExample,https://example.com,,ada,pw\n",
            EXAMPLE,
        ),
        (
            "blackberrycsv",
            "url,username,password,totp,extra,name,grouping,fav\nhttps://example.com,ada,pw,,n,Example,Work,1\n",
            "login Example [Work] | user=ada | pass=pw | uri=https://example.com | notes=n | favorite",
        ),
        (
            "blurcsv",
            "label,domain,username,email,password\nExample,https://example.com,,ada,pw\n",
            EXAMPLE,
        ),
        (
            "buttercupcsv",
            "!group_id,!group_name,title,username,password,URL,id,Branch\n1,Work,Example,ada,pw,https://example.com,x,Paris\n",
            "login Example [Work] | user=ada | pass=pw | uri=https://example.com | Branch=Paris",
        ),
        (
            "codebookcsv",
            "Entry,Category,Favorite,Username,Password,TOTP,Website,Note,PIN\nExample,Work,True,ada,pw,JBSWY3DP,https://example.com,n,9\n",
            "login Example [Work] | user=ada | pass=pw | totp=JBSWY3DP | uri=https://example.com | *PIN=9 | notes=n | favorite",
        ),
        (
            "delineacsv",
            "Secret Name,Folder Path,URL,Username,Password,Notes,Machine\nExample,\\Work\\Servers,https://example.com,ada,pw,n,m1\n",
            "login Example [Work/Servers] | user=ada | pass=pw | uri=https://example.com | Machine=m1 | notes=n",
        ),
        (
            "logmeoncecsv",
            "name,url,note,group,username,password,extra\nExample,https://example.com,n,Work,ada,pw,\n",
            "login Example [Work] | user=ada | pass=pw | uri=https://example.com | notes=n",
        ),
        (
            "meldiumcsv",
            "DisplayName,UserName,Password,Url,Notes\nExample,ada,pw,https://example.com,\n",
            EXAMPLE,
        ),
        (
            "passkeepcsv",
            "category,title,username,password,site,description,password2\nWork,Example,ada,pw,https://example.com,n,\n",
            "login Example [Work] | user=ada | pass=pw | uri=https://example.com | notes=n",
        ),
        (
            "saferpasscsv",
            "url,username,password,notes\nhttps://example.com,ada,pw,\n",
            "login example.com | user=ada | pass=pw | uri=https://example.com",
        ),
        (
            "securesafecsv",
            "Title,Username,Password,URL,Comment\nExample,ada,pw,https://example.com,\n",
            EXAMPLE,
        ),
        (
            "yoticsv",
            "Name,User name,Password,URL\nExample,ada,pw,https://example.com\n",
            EXAMPLE,
        ),
        ("upmcsv", "Example,ada,pw,https://example.com,\n", EXAMPLE),
        (
            "passboltcsv",
            "name,url,username,password,totp,extra,grouping,fav\nExample,https://example.com,ada,pw,,n,Work,\n",
            "login Example [Work] | user=ada | pass=pw | uri=https://example.com | notes=n",
        ),
        (
            "encryptrcsv",
            "Entry Type,Label,Notes,Text,Username,Password,Site URL,Type,Name on card,Card Number,CVV,Expiry\n\
             Password,Example,,,ada,pw,https://example.com,,,,,\n",
            EXAMPLE,
        ),
        (
            "ascendocsv",
            "Example,Login,ada,Password,pw,URL,https://example.com,Branch,Paris,note\n",
            "login Example | user=ada | pass=pw | uri=https://example.com | Branch=Paris | notes=note",
        ),
        (
            "padlockcsv",
            "name,category,username,password,url,PIN\nExample,Work,ada,pw,https://example.com,9\n",
            "login Example [Work] | user=ada | pass=pw | uri=https://example.com | *PIN=9",
        ),
        (
            "splashidcsv",
            "Web Logins,Example,ada,pw,https://example.com,x,note,Work\n",
            "login Example [Work] | user=ada | pass=pw | uri=https://example.com | notes=x⏎note",
        ),
        (
            "netwrixpasswordsecure",
            "\"Organisationseinheit\";\"DataTags\";\"Beschreibung\";\"Benutzername\";\"Passwort\";\"Internetseite\";\"Informationen\";\"One-Time Passwort\";\"Ort\"\n\
             \"Work\";\"t\";\"Example\";\"ada\";\"pw\";\"https://example.com\";\"n\";\"JBSWY3DP\";\"Paris\"\n",
            "login Example [Work] | user=ada | pass=pw | totp=JBSWY3DP | uri=https://example.com | Ort=Paris | notes=n",
        ),
        (
            "passpackcsv",
            "Entry Name,User ID,Password,URL,Tags,Notes,Shared Notes,Shared,Extra Fields\n\
             Example,ada,pw,https://example.com,\"{\"\"tags\"\":[\"\"{\\\"\"tag\\\"\":\\\"\"Work\\\"\"}\"\"]}\",n,,,\"{\"\"extraFields\"\":[\"\"{\\\"\"name\\\"\":\\\"\"Branch\\\"\",\\\"\"data\\\"\":\\\"\"Paris\\\"\"}\"\"]}\"\n",
            "login Example [Work] | user=ada | pass=pw | uri=https://example.com | Branch=Paris | notes=n",
        ),
        (
            "zohovaultcsv",
            "Password Name,Description,Password URL,SecretData,Notes,CustomData,Tags,Classification,Favorite,login_totp,Folder Name\n\
             Example,,https://example.com,\"SecretType:Web Account\nUser Name:ada\nPassword:pw\n\",n,\"Branch:Paris\",,E,1,,Work\n",
            "login Example [Work] | user=ada | pass=pw | uri=https://example.com | Branch=Paris | notes=n | favorite",
        ),
    ] {
        check(format, file, &[expected]);
    }
}

#[test]
fn tables_of_several_kinds() {
    check(
        "keepercsv",
        "Work,Example,ada,pw,https://example.com,note,Shared,TFC:Keeper,JBSWY3DP,Branch,Paris\n\
         ,Bank,,,,b,,Bank Account,Checking | 222 | 111,Name,Ada L,Branch,Paris\n\
         ,Pass,,,,,,Passport Number,N1,Name,Ada L,Date of Birth,\"6/2/1990\"\n",
        &[
            "login Example [Work] | user=ada | pass=pw | totp=JBSWY3DP | uri=https://example.com | \
             Branch=Paris | notes=note",
            "bank Bank | holder=Ada L | type=checking | number=222 | routing=111 | Branch=Paris | notes=b",
            "passport Pass | given=Ada | surname=L | born=1990-06-02 | number=N1",
        ],
    );
    check(
        "msecurecsv",
        "\"Example|1\",Login,Work,note,\"Website|2|https://example.com\",\"Username|7|ada\",\"Password|8|pw\"\n\
         \"Card|2\",Credit Card,Unassigned,,\"Card Number|9|4242424242424242\",\"Expiration Date|11|05/2027\",\"Security Code|9|123\",\"Name on Card|0|Ada L\",\"PIN|8|9\"\n",
        &[
            "login Example [Work] | user=ada | pass=pw | uri=https://example.com | notes=note",
            "card Card | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | year=2027 | \
             code=123 | *PIN=9",
        ],
    );
    for (file, expected) in [
        (
            "nickname,url,username,password,additionalInfo,twofaSecret,status,tags\n\
             Example,https://example.com,ada,pw,n,JBSWY3DP,active,Work\n",
            "login Example [Work] | user=ada | pass=pw | totp=JBSWY3DP | uri=https://example.com | notes=n",
        ),
        (
            "nickname,status,tags,cardNumber,cardName,exp_month,exp_year,cvv,additionalInfo\n\
             Card,,,4242424242424242,Ada L,05,2027,123,\n",
            "card Card | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | year=2027 | code=123",
        ),
        (
            "nickname,status,tags,firstName,middleName,lastName,email,firstAddressLine,title,gender,number,city,country,zipCode,additionalInfo\n\
             Me,,,Ada,,L,a@example.com,Street 1,Ms,Female,555,Paris,FR,75000,\n",
            "identity Me | title=Ms | first=Ada | last=L | address1=Street 1 | city=Paris | zip=75000 | \
             country=FR | email=a@example.com | phone=555 | gender=Female",
        ),
        (
            "nickname,status,tags,idType,idNumber,idName,idIssuanceDate,idExpirationDate,idCountry,additionalInfo\n\
             Pass,,,Passport,N1,Ada L,01/31/2020,01/31/2030,FR,\n",
            "passport Pass | given=Ada | surname=L | number=N1 | country=FR | issued=2020-01-31 | expires=2030-01-31",
        ),
        (
            "nickname,status,content\nText,active,words\n",
            "note Text | notes=words",
        ),
        (
            "nickname,status,authToken\nCode,active,JBSWY3DP\n",
            "login Code | totp=JBSWY3DP",
        ),
    ] {
        check("mykicsv", file, &[expected]);
    }
    check(
        "passwordagentcsv",
        "Example,ada,pw,note,https://example.com,1,2,3,Work>Servers\nBent,1\n",
        &[
            "login Example [Work/Servers] | user=ada | pass=pw | uri=https://example.com | notes=note",
        ],
    );
    check(
        "passwordxpcsv",
        "Title;User name;Account;URL;Password;Modified;Created;Expire on;Description;Modified by\n\
         [Work];;;;;;;;;\n>>>;;;;;;;;;\n\
         Example;ada;acc;https://example.com;pw;;;;n;\n",
        &[
            "login Example [Work] | user=ada | pass=pw | uri=https://example.com | Account=acc | notes=n",
        ],
    );
    check(
        "remembearcsv",
        "id,type,trash,pinned,createdAt,name,website,username,password,notes,cardholder,number,verification,expiryMonth,expiryYear,zipCode\n\
         1,LoginItem,,1,x,Example,https://example.com,ada,pw,n,,,,,,\n\
         2,CreditCardItem,,,x,Card,,,,,Ada L,4242424242424242,123,05,2027,75000\n\
         3,LoginItem,1,,x,Gone,,,,,,,,,,\n",
        &[
            "login Example | user=ada | pass=pw | uri=https://example.com | notes=n",
            "card Card | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | year=2027 | \
             code=123 | Zip code=75000",
        ],
    );
    check(
        "roboformcsv",
        "Name,Url,MatchUrl,Login,Pwd,Note,Folder,RfFieldsV2\n\
         Example,https://example.com,https://example.com,ada,pw,n,/Work,\"user,,,txt,ada\",\"pass,,,pwd,pw\",\"TOTP KEY$,,,txt,JBSWY3DP\",\"Branch$,,,txt,Paris, France\",\"Code,,,pwd,9\"\n",
        &[
            "login Example [Work] | user=ada | pass=pw | totp=JBSWY3DP | uri=https://example.com | \
           Branch=Paris, France | *Code=9 | notes=n",
        ],
    );
    check(
        "truekeycsv",
        "autologin,favorite,hexColor,login,name,password,protectedWithMasterPassword,subdomainOnly,type,tk_export_version,url,kind,note,title,document_content,memo,cardholder,number,expiryDate\n\
         true,true,#fff,ada,Example,pw,false,false,site,,https://example.com,login,,,,n,,,\n\
         ,,,,Card,,,,,,,cc,,,,,Ada L,4242424242424242,2027-05-01T00:00:00Z\n\
         ,,,,,,,,,,,note,,Text,words,,,,\n",
        &[
            "login Example | user=ada | pass=pw | uri=https://example.com | notes=n | favorite",
            "card Card | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | year=2027",
            "note Text | notes=words",
        ],
    );
}

#[test]
fn json_files() {
    check(
        "avastjson",
        r#"{"logins":[{"custName":"Example","loginName":"ada","pwd":"pw","url":"https://example.com","note":""}],
            "notes":[{"label":"Text","text":"words"}],
            "cards":[{"custName":"Card","holderName":"Ada L","cardNumber":"4242424242424242","cvv":"123","expirationDate":{"month":"5","year":"2027"}}]}"#,
        &[
            EXAMPLE,
            "note Text | notes=words",
            "card Card | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | year=2027 | code=123",
        ],
    );
    check(
        "fsecurefsk",
        r#"{"data":{"a":{"service":"Example","username":"ada","password":"pw","url":"https://example.com","notes":"","type":1,"favorite":1},
            "b":{"service":"Card","username":"Ada L","password":"9","creditNumber":"4242424242424242","creditCvv":"123","creditExpiry":"05/27","type":2,"favorite":0}}}"#,
        &[
            &format!("{EXAMPLE} | favorite"),
            "card Card | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | year=2027 | \
             code=123 | *PIN=9",
        ],
    );
    let gnome = check(
        "gnomejson",
        r#"{"Login":[{"display_name":"https://example.com/","secret":"pw","attributes":{"username_value":"ada","application":"chrome","submit_element":"go"}},
                     {"display_name":"Network secret","secret":"x","attributes":{}}]}"#,
        &[
            "login example.com [Login] | user=ada | pass=pw | uri=https://example.com/ | submit_element=go",
        ],
    );
    assert_eq!(gnome.warnings, ["1 secrets of programs were left out."]);
    check(
        "passkyjson",
        r#"{"encrypted":false,"passwords":[{"website":"https://example.com","username":"ada","password":"pw","message":"n"}]}"#,
        &["login https://example.com | user=ada | pass=pw | uri=https://example.com | notes=n"],
    );
    assert_eq!(
        fails("passkyjson", r#"{"encrypted":true,"passwords":[]}"#),
        ImportError::Encrypted
    );
    check(
        "passmanjson",
        r#"[{"label":"Example","username":"ada","email":"a@example.com","password":"pw","url":"https://example.com","description":"n",
             "otp":{"secret":"JBSWY3DP"},"tags":[{"text":"Work"}],"custom_fields":[{"label":"Code","value":"9","field_type":"password"},{"label":"Branch","value":"Paris","field_type":"text"}]}]"#,
        &[
            "login Example [Work] | user=ada | pass=pw | totp=JBSWY3DP | uri=https://example.com | \
           Email=a@example.com | *Code=9 | Branch=Paris | notes=n",
        ],
    );
    check(
        "passwordbossjson",
        r#"{"folders":[{"id":"f","name":"Work"}],"items":[
            {"name":"Example","type":"Website","folder":"f","login_url":"https://example.com","identifiers":{"username":"ada","password":"pw","notes":"a\\nb","customFields":[{"name":"Branch","value":"Paris"}]}},
            {"name":"Card","type":"CreditCard","identifiers":{"nameOnCard":"Ada L","cardNumber":"4242424242424242","expirationDate":"2027-05-01T00:00:00","security_code":"123","cardType":"Visa","pin":"9"}}]}"#,
        &[
            "login Example [Work] | user=ada | pass=pw | uri=https://example.com | Branch=Paris | notes=a⏎b",
            "card Card | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | year=2027 | \
             code=123 | *pin=9",
        ],
    );
    check(
        "psonojson",
        r#"{"folders":[{"name":"Work","items":[{"type":"website_password","name":"Example","website_password_title":"Example","website_password_url":"https://example.com","website_password_username":"ada","website_password_password":"pw","website_password_notes":"n","website_password_auto_submit":false,"urlfilter":"example.com"}],
             "folders":[{"name":"A/B","items":[{"type":"note","note_title":"Text","note_notes":"words"}]}]}],
            "items":[{"type":"totp","totp_title":"Code","totp_code":"JBSWY3DP","totp_digits":8,"totp_period":60,"totp_algorithm":"SHA256"},
                     {"type":"environment_variables","environment_variables_title":"Env","environment_variables_variables":[{"key":"K","value":"v"}]}]}"#,
        &[
            "login Code | totp=otpauth://totp/Psono?secret=JBSWY3DP&algorithm=SHA256&digits=8&period=60",
            "note Env | *K=v",
            "login Example [Work] | user=ada | pass=pw | uri=https://example.com | notes=n",
            "note Text [Work/A-B] | notes=words",
        ],
    );
    let keeper = r#"{"shared_folders":[{"path":"Shared"}],"records":[
        {"title":"Example","login":"ada","password":"pw","login_url":"https://example.com","notes":"n","$type":"login","last_modified":1700000000,
         "custom_fields":{"$oneTimeCode::1":"otpauth://totp/a?secret=JBSWY3DP","Branch":"Paris","$secret:Code:1":"9","$pinCode::1":"1"},"folders":[{"shared_folder":"Shared","folder":"Inner"}]},
        {"title":"Card","$type":"bankCard","custom_fields":{"$paymentCard::1":{"cardNumber":"4242424242424242","cardExpirationDate":"05/2027","cardSecurityCode":"123"},"$text:cardholderName:1":"Ada L"}},
        {"title":"Bank","$type":"bankAccount","login":"","notes":"b","custom_fields":{"$bankAccount::1":{"accountType":"Checking","routingNumber":"111","accountNumber":"222"},"$name::1":{"first":"Ada","last":"L"},"Branch":"Paris"}},
        {"title":"Licence","$type":"driverLicense","custom_fields":{"$accountNumber:dlNumber:1":"D1","$name::1":{"first":"Ada","middle":"","last":"L"},"$birthDate::1":644284800,"$expirationDate::1":1896004800}},
        {"title":"Social","$type":"ssnCard","custom_fields":{"$accountNumber:identityNumber:1":"S1","$name::1":{"first":"Ada","last":"L"}}}]}"#;
    for format in ["keeperjson", "keeper"] {
        check(
            format,
            keeper,
            &[
                "login Example [Shared/Inner] | user=ada | pass=pw | totp=otpauth://totp/a?secret=JBSWY3DP | \
                 uri=https://example.com | Branch=Paris | *Code=9 | *PIN=1 | notes=n",
                "card Card | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | year=2027 | code=123",
                "bank Bank | holder=Ada L | type=checking | number=222 | routing=111 | Branch=Paris | notes=b",
                "license Licence | first=Ada | last=L | born=1990-06-02 | number=D1 | expires=2030-01-30",
                "identity Social | first=Ada | last=L | ssn=S1",
            ],
        );
    }
}

#[test]
fn xml_files() {
    check(
        "delineaxml",
        r#"<?xml version="1.0" encoding="utf-16"?><ImportFile xmlns:xsd="http://www.w3.org/2001/XMLSchema"><Folders><Folder><FolderName>Empty</FolderName><FolderPath>\Empty</FolderPath></Folder></Folders>
           <Secrets><Secret><SecretName>Example</SecretName><FolderPath>\Work\Servers</FolderPath><SecretItems>
           <SecretItem><FieldName>URL</FieldName><Slug>url</Slug><Value>https://example.com</Value></SecretItem>
           <SecretItem><Slug>username</Slug><Value>ada</Value></SecretItem><SecretItem><Slug>password</Slug><Value>pw</Value></SecretItem>
           <SecretItem><Slug>notes</Slug><Value /></SecretItem><SecretItem><Slug>machine</Slug><Value>m1</Value></SecretItem></SecretItems></Secret></Secrets></ImportFile>"#,
        &[
            "login Example [Work/Servers] | user=ada | pass=pw | uri=https://example.com | machine=m1",
        ],
    );
    check(
        "passworddragonxml",
        "<?xml version='1.0'?><PasswordManager version='2.0'><record><Account-Name>Example</Account-Name><User-Id>ada</User-Id><Password>pw</Password><URL>https://example.com</URL><Notes>null</Notes><Category>Work</Category><Attribute-1>Paris</Attribute-1><Attribute-2>null</Attribute-2></record></PasswordManager>",
        &[
            "login Example [Work] | user=ada | pass=pw | uri=https://example.com | Attribute-1=Paris",
        ],
    );
    check(
        "pwsafexml",
        r#"<?xml version="1.0"?><passwordsafe delimiter="|"><entry id="1"><group><![CDATA[Work.Servers]]></group><title><![CDATA[Example]]></title><username><![CDATA[ada]]></username><password><![CDATA[p<w]]></password><url><![CDATA[https://example.com]]></url><notes><![CDATA[a|b]]></notes>
           <pwhistory><history_entries><history_entry num="1"><changedx>2023-01-01T00:00:00</changedx><oldpassword>older</oldpassword></history_entry></history_entries></pwhistory></entry></passwordsafe>"#,
        &[
            "login Example [Work/Servers] | user=ada | pass=p<w | uri=https://example.com | notes=a⏎b | old=older",
        ],
    );
    let cloud = check(
        "safeincloudxml",
        r#"
<?xml version="1.0" encoding="utf-8"?><database><label name="Work" id="1"/><card title="Template" template="true"/>
           <card title="Example" star="true"><field name="Login" type="login">ada</field><field name="Password" type="password">pw</field><field name="Second" type="password">pw2</field><field name="Website" type="website">https://example.com</field><field name="Code" type="one_time_password">JBSWY3DP</field><field name="Branch" type="text">Paris</field><label_id>1</label_id><notes>n</notes><image>x</image></card>
           <card title="Card"><field name="Number" type="number" autofill="cc-number">4242424242424242</field><field name="Owner" type="text" autofill="cc-name">Ada L</field><field name="Expires" type="expiry" autofill="cc-exp">05/27</field><field name="CVV" type="pin" autofill="cc-csc">123</field><field name="PIN" type="pin">9</field></card>
           <card title="Text" type="note"><notes>words</notes></card><card title="Gone" deleted="true"/></database>"#,
        &[
            "login Example [Work] | user=ada | pass=pw | totp=JBSWY3DP | uri=https://example.com | \
             *Second=pw2 | Branch=Paris | notes=n | favorite",
            "card Card | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | year=2027 | \
             code=123 | *PIN=9",
            "note Text | notes=words",
        ],
    );
    assert_eq!(cloud.warnings.len(), 1);
    check(
        "stickypasswordxml",
        r#"<?xml version="1.0"?><root><Database><Logins><Login ID="L1" Name="ada" Password="pw"/></Logins>
           <Accounts><Account ID="A1" Name="Example" Link="https://example.com" Comments="a/nb" ParentID="G2"><LoginLinks><Login SourceLoginID="L1"/></LoginLinks></Account></Accounts>
           <Groups><Group ID="G1" Name="Work" ParentID="G0"/><Group ID="G2" Name="Servers" ParentID="G1"/></Groups></Database></root>"#,
        &[
            "login Example [Work/Servers] | user=ada | pass=pw | uri=https://example.com | notes=a⏎b",
        ],
    );
    let depot = r#"<?xml version="1.0" encoding="utf-8"?><passwordfile><header><application>Password Depot</application><version>17.0.0</version><dataformat>17</dataformat><encrypted>False</encrypted></header>
        <passwords><group name="Root" fingerprint=""><group name="Work" fingerprint="G1">
        <item><description>Example</description><type>0</type><password>pw</password><username>ada</username><url>https://example.com</url><comment>n</comment><expirydate>00.00.0000</expirydate><fingerprint>F1</fingerprint><category>Web</category>
          <customfields><field><name>Branch</name><value>Paris</value><visible>-1</visible><type>0</type></field><field><name>Since</name><value>45292</value><visible>-1</visible><type>3</type></field><field><name>Code</name><value>9</value><visible>-1</visible><type>1</type></field></customfields>
          <tans><tan><number>1</number><value>111</value></tan></tans></item>
        <item><description>Card</description><type>1</type><fingerprint>F2</fingerprint><customfields>
          <field name="IDS_CardHolder" value="Ada L" visible="-1" type="0"/><field name="IDS_CardNumber" value="4242424242424242" visible="-1" type="0"/><field name="IDS_CardExpires" value="05/2027" visible="-1" type="0"/><field name="IDS_CardCode" value="123" visible="0" type="0"/></customfields></item>
        <item><description>Bank</description><type>5</type><comment>b</comment><customfields><field name="IDS_ECHolder" value="Ada L" visible="-1" type="0"/><field name="IDS_ECIBAN" value="I1" visible="-1" type="0"/></customfields></item>
        </group></group></passwords><favorites>RjEKRjk=</favorites></passwordfile>"#;
    check(
        "passworddepot17xml",
        depot,
        &[
            "login Example [Work] | user=ada | pass=pw | uri=https://example.com | Branch=Paris | \
             Since=2024-01-01 | *Code=9 | *TAN 1 value=111 | Category=Web | notes=n | favorite",
            "card Card [Work] | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | \
             year=2027 | code=123",
            "bank Bank [Work] | holder=Ada L | iban=I1 | notes=b",
        ],
    );
    let locked = depot.replace("<encrypted>False", "<encrypted>True");
    assert_eq!(fails("passworddepot17xml", locked), ImportError::Encrypted);
    let old = depot.replace(">17", ">15");
    assert_eq!(fails("passworddepot17xml", old), ImportError::Unsupported);
}

#[test]
fn text_files() {
    check(
        "clipperzhtml",
        "<html><body><textarea>[{\"label\":\"Example\u{e009}tag\",\"data\":{\"notes\":\"a\\\\nb\"},\"currentVersion\":{\"fields\":{\
         \"1\":{\"label\":\"Web\",\"value\":\"https://example.com\",\"actionType\":\"URL\",\"hidden\":false},\
         \"2\":{\"label\":\"Username\",\"value\":\"ada\",\"actionType\":\"NONE\",\"hidden\":false},\
         \"3\":{\"label\":\"Password\",\"value\":\"p&amp;w\",\"actionType\":\"PASSWORD\",\"hidden\":true},\
         \"4\":{\"label\":\"Safe\",\"value\":\"9\",\"actionType\":\"NONE\",\"hidden\":true}}}}]</textarea></body></html>",
        &["login Example | user=ada | pass=p&w | uri=https://example.com | *Safe=9 | notes=a⏎b"],
    );
    check(
        "kasperskytxt",
        "Websites\r\n\r\nWebsite name: Example\r\nWebsite URL: https://example.com\r\nLogin name: mine\r\nLogin: ada\r\nPassword: p: w\r\nComment: a\r\nb: c\r\n\r\n---\r\n\r\n\
         Applications\r\n\r\nApplication: Program\r\nLogin name: \r\nLogin: bob\r\nPassword: x\r\nComment: \r\n\r\n---\r\n\r\n\
         Notes\r\n\r\nName: Text\r\nText: line 1\r\nline 2\r\n\r\n---\r\n",
        &[
            "login Example: mine | user=ada | pass=p: w | uri=https://example.com | notes=a⏎b: c",
            "login Program | user=bob | pass=x",
            "note Text | notes=line 1⏎line 2",
        ],
    );
    check(
        "passwordwallettxt",
        "Example\thttps://example.com\tada\tpw\ta¬b\tWork\n",
        &["login Example [Work] | user=ada | pass=pw | uri=https://example.com | notes=a⏎b"],
    );
}
