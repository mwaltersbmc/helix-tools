/* Generated from use-cases.json - run update-bundled-data.ps1 after editing the JSON. */
window.HITT_USE_CASES = {
  "meta": {
    "tool": "Helix IS Triage Tool (HITT)",
    "scriptUrl": "https://raw.githubusercontent.com/mwaltersbmc/helix-tools/main/hitt/hitt.sh",
    "docsRepoPath": "hitt/",
    "helpBaseUrl": "https://mwaltersbmc.github.io/helix-tools/hitt/index.html",
    "groupingHelp": "Edit topics[] for section titles and order. Each use case has topicId (must match a topic id) and order (sort key within that section, lower first). Direct links use helpBaseUrl plus #use-case-<id> (for example https://mwaltersbmc.github.io/helix-tools/hitt/index.html#use-case-download-hitt)."
  },
  "topics": [
    {
      "id": "getting-started",
      "title": "Getting Started and Configuring HITT",
      "order": 10
    },
    {
      "id": "jenkins-checks",
      "title": "Jenkins Checks & Configuration",
      "order": 20
    },
    {
      "id": "helix-deployment",
      "title": "Helix Deployment Checks and Options",
      "order": 30
    },
    {
      "id": "pipeline-mgmt",
      "title": "Jenkins Pipeline Management",
      "order": 40
    },
    {
      "id": "helix-is-mgmt",
      "title": "Helix IS Management Options",
      "order": 50
    },
    {
      "id": "helix-system-info",
      "title": "Displaying information about a Helix system",
      "order": 55
    },
    {
      "id": "tctl-options",
      "title": "tctl Options",
      "order": 60
    },
    {
      "id": "querying-ar-forms",
      "title": "Querying AR Forms",
      "order": 65
    },
    {
      "id": "other-features",
      "title": "Other Features",
      "order": 70
    },
    {
      "id": "hitt-results",
      "title": "HITT Results",
      "order": 80
    },
    {
      "id": "hitt-help",
      "title": "HITT Help and Troubleshooting",
      "order": 90
    }
  ],
  "useCases": [
    {
      "id": "download-hitt",
      "topicId": "getting-started",
      "order": 10,
      "title": "I want to download the HITT script",
      "commands": [
        "mkdir hitt && cd hitt && curl -skO https://raw.githubusercontent.com/mwaltersbmc/helix-tools/main/hitt/hitt.sh && chmod a+x hitt.sh"
      ],
      "notes": [
        "Optional: curl -skO https://raw.githubusercontent.com/mwaltersbmc/helix-tools/main/hitt/dbjars.tgz in the same directory to enable database validation (see README).",
        "Optional: download hitt.sh.sha256 from the same folder on GitHub and run sha256sum -c hitt.sh.sha256 to confirm the script was not altered in transit.",
        "Run as the git user on the Deployment Engine where Jenkins is installed."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#quick-start",
      "video": {
        "enabled": true,
        "script": "download-hitt",
        "voice": "azure_ryan_chat"
      }
    },
    {
      "id": "hitt-config-change",
      "topicId": "getting-started",
      "order": 20,
      "title": "I want to change my HITT configuration",
      "commands": [
        "vi hitt.conf",
        "rm hitt.conf && bash hitt.sh -m post-hp"
      ],
      "notes": [
        "Or delete the file and re-run HITT to be prompted again — use the second command above. HITT will offer namespace menus from your environment.",
        "Namespace menus list discovered candidates first, with an Other option to pick any cluster namespace (for example an empty namespace on a cluster that already has deployments elsewhere).",
        "hitt.conf holds Helix Platform namespace, Helix IS namespace, customer service, environment, Deployment Engine host and login, and tool paths.",
        "For a second config file without renaming the default, keep multiple files and pass -c /path/to/other.conf when you run HITT."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#configuration",
      "video": {
        "enabled": true,
        "script": "hitt-config-change",
        "voice": "azure_ryan_chat"
      }
    },
    {
      "id": "alt-config",
      "topicId": "getting-started",
      "order": 30,
      "title": "I want to use a different hitt.conf file",
      "commands": [
        "bash hitt.sh -c /path/to/other.conf -m pre-is"
      ],
      "notes": [
        "Combine -c with any mode or feature that normally reads hitt.conf."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#configuration",
      "video": {
        "enabled": false,
        "script": "alt-config"
      }
    },
    {
      "id": "config-override",
      "topicId": "getting-started",
      "order": 35,
      "title": "I want to override values from hitt.conf for a single run",
      "commands": [
        "bash hitt.sh -h override",
        "bash hitt.sh -m pre-is -H my-hp-ns -I my-is-ns -C myservice -E prod",
        "bash hitt.sh -m jenkins -J https://jenkins.example.com:8443 -U myuser -P mypassword"
      ],
      "notes": [
        "Uppercase switches replace one setting from hitt.conf without editing the file: -H HP namespace, -I IS namespace, -C CUSTOMER_SERVICE, -E ENVIRONMENT, -D Jenkins namespace, -J full Jenkins URL, -U username, -P password.",
        "Combine override switches with any mode or feature that reads hitt.conf (examples above use pre-is and jenkins).",
        "Run bash hitt.sh -h override for the full list on the console."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#config-overrides",
      "video": {
        "enabled": false,
        "script": "config-override"
      }
    },
    {
      "id": "update-hitt-latest",
      "topicId": "getting-started",
      "order": 40,
      "title": "I want to update to the latest version of the HITT script",
      "commands": [
        "cd /path/to/hitt && curl -skO https://raw.githubusercontent.com/mwaltersbmc/helix-tools/main/hitt/hitt.sh",
        "chmod a+x hitt.sh   # optional"
      ],
      "notes": [
        "Use the same directory where you keep hitt.sh and hitt.conf so settings are preserved.",
        "If you track the repo with git instead, pull the latest hitt/hitt.sh from helix-tools."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#quick-start",
      "video": {
        "enabled": false,
        "script": "update-hitt-latest"
      }
    },
    {
      "id": "ignore-proxy",
      "topicId": "getting-started",
      "order": 50,
      "title": "I want to stop HITT from using my proxy",
      "commands": [
        "bash hitt.sh -x -m post-is"
      ],
      "notes": [
        "-x makes HITT ignore https_proxy / http_proxy / no_proxy for curl, openssl, and SSLPoke (see README Advanced CLI Options).",
        "Combine -x with whichever mode you need (example uses post-is)."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#advanced-cli-options",
      "video": {
        "enabled": false,
        "script": "ignore-proxy"
      }
    },
    {
      "id": "jenkins-check",
      "topicId": "jenkins-checks",
      "order": 10,
      "title": "I want to check the Jenkins configuration",
      "commands": [
        "bash hitt.sh -m jenkins"
      ],
      "notes": [
        "Validates nodes, credentials, libraries, and related Jenkins setup (read-only checks).",
        "Requires a working Deployment Engine login configured in HITT."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#running-hitt",
      "video": {
        "enabled": false,
        "script": "jenkins-check"
      }
    },
    {
      "id": "dump-jenkins-creds",
      "topicId": "jenkins-checks",
      "order": 20,
      "title": "I want to display Jenkins credentials and pipeline passwords",
      "commands": [
        "bash hitt.sh -j",
        "bash hitt.sh -p -m pre-is",
        "bash hitt.sh -p -k \"get last\""
      ],
      "notes": [
        "-j prints Jenkins credential usernames/passwords and can write kubeconfig.jenkins from the Jenkins kubeconfig credential.",
        "-p includes plain pipeline password values in -k get output and in values.log during pre-is—use only on a trusted host and protect the output."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#advanced-cli-options",
      "video": {
        "enabled": false,
        "script": "dump-jenkins-creds"
      }
    },
    {
      "id": "fix-kubeconfig",
      "topicId": "jenkins-checks",
      "order": 30,
      "title": "I want to update the Jenkins kubeconfig credential with a new kubeconfig file",
      "commands": [
        "bash hitt.sh -f \"jenkins kubeconfig\"",
        "bash hitt.sh -f \"jenkins kubeconfig /path/to/kubeconfig\""
      ],
      "notes": [
        "Without a path, HITT uses ~/.kube/config. The file is validated before updating the Jenkins credential.",
        "When Jenkins runs in-cluster, only certain jenkins fix sub-modes are allowed; see script messages if you hit that guard."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-fix-mode.md",
      "video": {
        "enabled": false,
        "script": "fix-kubeconfig"
      }
    },
    {
      "id": "fix-jenkins-credentials",
      "topicId": "jenkins-checks",
      "order": 40,
      "title": "I want to create/reset the Jenkins username/password credentials",
      "commands": [
        "bash hitt.sh -f \"jenkins credentials\""
      ],
      "notes": [
        "You will be prompted for the git user password where required.",
        "Does not update the kubeconfig credential; use jenkins kubeconfig separately."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-fix-mode.md",
      "video": {
        "enabled": false,
        "script": "fix-jenkins-credentials"
      }
    },
    {
      "id": "fix-jenkins-scriptapproval",
      "topicId": "jenkins-checks",
      "order": 50,
      "title": "I want to complete the Jenkins script approvals",
      "commands": [
        "bash hitt.sh -f \"jenkins scriptapproval\""
      ],
      "notes": [
        "Adds the approvals required for the deployment pipeline scripts (see README-fix-mode)."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-fix-mode.md",
      "video": {
        "enabled": false,
        "script": "fix-jenkins-scriptapproval"
      }
    },
    {
      "id": "fix-jenkins-pipelinelibs",
      "topicId": "jenkins-checks",
      "order": 60,
      "title": "I want to reset/fix the Jenkins global shared library definitions",
      "commands": [
        "bash hitt.sh -f \"jenkins pipelinelibs\"",
        "bash hitt.sh -f \"jenkins pipelinelibs /path/to/LIBRARY_REPO\""
      ],
      "notes": [
        "Creates or updates the pipeline-framework and JENKINS-27413-workaround-library global trusted libraries.",
        "Without a path, you are prompted to pick the library .git directory."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-fix-mode.md",
      "video": {
        "enabled": false,
        "script": "fix-jenkins-pipelinelibs"
      }
    },
    {
      "id": "fix-jenkins-dryrun",
      "topicId": "jenkins-checks",
      "order": 70,
      "title": "I want to start a dry run of all the Helix pipelines",
      "commands": [
        "bash hitt.sh -f \"jenkins dryrun\""
      ],
      "notes": [
        "Dry-run builds all Helix deployment pipelines—useful after swapping git repo content for an upgrade (see README-fix-mode)."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-fix-mode.md",
      "video": {
        "enabled": false,
        "script": "fix-jenkins-dryrun"
      }
    },
    {
      "id": "fix-jenkins-all",
      "topicId": "jenkins-checks",
      "order": 80,
      "title": "I want to run all Jenkins-oriented fixes at once (new Jenkins host)",
      "commands": [
        "bash hitt.sh -f \"jenkins all\""
      ],
      "notes": [
        "Runs the Jenkins fix bundle except dryrun. Review README-fix-mode for what each piece does."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-fix-mode.md",
      "video": {
        "enabled": false,
        "script": "fix-jenkins-all"
      }
    },
    {
      "id": "fix-realm",
      "topicId": "helix-deployment",
      "order": 10,
      "title": "I want to create the SSO realm for my Helix IS deployment",
      "commands": [
        "bash hitt.sh -f realm"
      ],
      "notes": [
        "Creates or updates the Helix Service Management SSO realm from your HITT settings (namespace, CUSTOMER_SERVICE, ENVIRONMENT).",
        "Can be used after Helix Platform is installed to add the realm before IS deployment."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-fix-mode.md",
      "video": {
        "enabled": false,
        "script": "fix-realm"
      }
    },
    {
      "id": "fix-resetssopwd",
      "topicId": "helix-deployment",
      "order": 20,
      "title": "I want to reset the SSO admin password to the default value",
      "commands": [
        "bash hitt.sh -f resetssopwd"
      ],
      "notes": [
        "Confirms the SSO Admin user exists, then prompts before resetting to the BMC default password."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-fix-mode.md",
      "video": {
        "enabled": false,
        "script": "fix-resetssopwd"
      }
    },
    {
      "id": "mode-post-hp",
      "topicId": "helix-deployment",
      "order": 30,
      "title": "I want to run checks on the Helix Platform deployment (post-hp)",
      "commands": [
        "bash hitt.sh -m post-hp"
      ],
      "notes": [
        "Validates Helix Platform and SSO realm configuration; skips Deployment Engine checks.",
        "Requires Helix Platform namespace configured in HITT."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#features--modes",
      "video": {
        "enabled": false,
        "script": "mode-post-hp"
      }
    },
    {
      "id": "mode-pre-is",
      "topicId": "helix-deployment",
      "order": 40,
      "title": "I want to check HELIX_ONPREM_DEPLOYMENT pipeline values before a deployment (pre-is)",
      "commands": [
        "bash hitt.sh -m pre-is"
      ],
      "notes": [
        "Run after HELIX_GENERATE_CONFIG completes; validates pipeline inputs against the cluster and Jenkins.",
        "To export or inspect raw parameter JSON from Jenkins builds, use pipeline mode (-k \"get …\") in Jenkins Pipeline Management."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#features--modes",
      "video": {
        "enabled": false,
        "script": "mode-pre-is"
      }
    },
    {
      "id": "mode-post-is",
      "topicId": "helix-deployment",
      "order": 50,
      "title": "I want to run checks on the Helix IS deployment (post-is)",
      "commands": [
        "bash hitt.sh -m post-is"
      ],
      "notes": [
        "Post-deployment Helix IS checks against your live Helix IS deployment.",
        "Some checks run a short-lived tctl task (same approach as the HELIX_ITSM_INTEROPS pipeline), then remove it."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#features--modes",
      "video": {
        "enabled": false,
        "script": "mode-post-is"
      }
    },
    {
      "id": "troubleshoot-failed-onprem-pipeline",
      "topicId": "helix-deployment",
      "order": 55,
      "title": "I want to troubleshoot a failed HELIX_ONPREM_DEPLOYMENT pipeline build",
      "commands": [
        "bash hitt.sh -m pre-is",
        "bash hitt.sh -m post-is"
      ],
      "notes": [
        "Start with pre-is: it validates HELIX_ONPREM_DEPLOYMENT inputs against the Deployment Engine and your environment (same timing as before a fresh deploy—useful even after a failure to catch bad parameters or drift).",
        "If the pipeline run is in service or upgrade mode (changing an already deployed environment), run post-is next. post-is exercises checks against the live Helix IS deployment and can surface issues in the current stack that relate to the failure."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#features--modes",
      "video": {
        "enabled": false,
        "script": "troubleshoot-failed-onprem-pipeline"
      }
    },
    {
      "id": "pipeline-get",
      "topicId": "pipeline-mgmt",
      "order": 10,
      "title": "I want to view or save pipeline values to a file",
      "commands": [
        "bash hitt.sh -k \"get defaults\"",
        "bash hitt.sh -k \"get last\"",
        "bash hitt.sh -k \"get lastsuccessful\"",
        "bash hitt.sh -k \"get kickstart\"",
        "bash hitt.sh -k \"get 42\"",
        "bash hitt.sh -k \"get kickstart kickstart-preview.json\"",
        "bash hitt.sh -k \"get lastsuccessful values.json\"",
        "bash hitt.sh -p -k \"get lastsuccessful values.json\"",
        "bash hitt.sh -p -k \"get kickstart kickstart-preview.json\""
      ],
      "notes": [
        "Outputs JSON to the console unless you pass a filename as the last argument.",
        "get kickstart merges Jenkins defaults with values discovered from Helix Platform (same sources as kickstart build) without queuing a run.",
        "get kickstart omits file upload parameters and INPUT_CONFIG_METHOD, and sets all Pipelines section checkboxes to false.",
        "Password parameters (names containing PASSWORD) are redacted as ***REDACTED*** unless you use -p.",
        "Use -p when saving a file for build or migration; protect output on trusted hosts only.",
        "For a full edit-then-build workflow, see pipeline-kickstart-build-file under Pipeline Management.",
        "Requires a working Deployment Engine login."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-pipeline-mode.md",
      "video": {
        "enabled": false,
        "script": "pipeline-get"
      }
    },
    {
      "id": "pipeline-kickstart-preview",
      "topicId": "pipeline-mgmt",
      "order": 12,
      "title": "I want to preview kickstart pipeline values without starting a Jenkins run",
      "commands": [
        "bash hitt.sh -k \"get kickstart\"",
        "bash hitt.sh -k \"get kickstart kickstart-preview.json\""
      ],
      "notes": [
        "Requires a working Deployment Engine login and Helix Platform already deployed — same discovery as kickstart build.",
        "Shows merged Jenkins defaults plus values HITT can read from your environment; file parameters and INPUT_CONFIG_METHOD are omitted; Pipelines checkboxes are false.",
        "Use before kickstart or before saving a file for build, to confirm namespaces, domain, registry, sign-on, and related fields look correct.",
        "Passwords are redacted unless you add -p (needed if you will save the file for build)."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-pipeline-mode.md#get-kickstart--preview-values-without-starting-a-run",
      "video": {
        "enabled": false,
        "script": "pipeline-kickstart-preview"
      }
    },
    {
      "id": "pipeline-kickstart-build-file",
      "topicId": "pipeline-mgmt",
      "order": 15,
      "title": "I want a pipeline build file with all known values already filled in",
      "commands": [
        "bash hitt.sh -p -k \"get kickstart deploy-params.json\"",
        "bash hitt.sh -k \"build deploy-params.json\""
      ],
      "notes": [
        "Step 1: save JSON with every value HITT can discover from Helix Platform and your HITT settings. Use -p so password fields are real values, not ***REDACTED***.",
        "Step 2: edit deploy-params.json — add database settings, turn on the Pipelines checkboxes you need, and any other required fields kickstart does not set.",
        "Step 3: build queues HELIX_ONPREM_DEPLOYMENT; then open Jenkins, Rebuild the last run, attach file uploads (certificates, configs), and review before a full deploy.",
        "Alternative to bash hitt.sh -k kickstart when you want to review or change the JSON on disk before anything is queued."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-pipeline-mode.md#get-kickstart--preview-values-without-starting-a-run",
      "video": {
        "enabled": false,
        "script": "pipeline-kickstart-build-file"
      }
    },
    {
      "id": "pipeline-build",
      "topicId": "pipeline-mgmt",
      "order": 20,
      "title": "I want to push saved pipeline values into Jenkins as a new build",
      "commands": [
        "bash hitt.sh -k \"build values.json\""
      ],
      "notes": [
        "After this, open HELIX_ONPREM_DEPLOYMENT in Jenkins, rebuild the last job, and review parameters (README warns the generated build is expected to fail until you adjust values).",
        "Works with any JSON from get (defaults, last, lastsuccessful, kickstart, or a build number) or a hand-edited copy — commonly deploy-params.json from get kickstart after you add DB and pipeline choices.",
        "Export settings with bash hitt.sh -p -k \"get ... values.json\" if password parameters must be included; get without -p writes ***REDACTED*** placeholders.",
        "PIPELINES section booleans are forced off unless already in your JSON; file upload parameters are stripped automatically when the build is submitted."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-pipeline-mode.md",
      "video": {
        "enabled": false,
        "script": "pipeline-build"
      }
    },
    {
      "id": "pipeline-kickstart",
      "topicId": "pipeline-mgmt",
      "order": 25,
      "title": "I want to start a new deployment with pipeline values filled from Helix Platform",
      "commands": [
        "bash hitt.sh -k kickstart"
      ],
      "notes": [
        "Use when Helix Platform is already in the cluster and you are starting a new Helix IS deployment. Requires a working Deployment Engine login.",
        "HITT reads your environment (namespaces, domain, sign-on, registry, logging, and related settings), queues a HELIX_ONPREM_DEPLOYMENT run, then you open the job in Jenkins, rebuild the last run, and complete anything still missing — database details, passwords, file uploads, and which pipelines to run.",
        "Same safeguards as build: Pipelines checkboxes are turned off by default and file attachments are not sent from HITT.",
        "If you want to review or edit values before queuing, use get kickstart → edit JSON → build instead (see pipeline-kickstart-build-file use case)."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-pipeline-mode.md#kickstart--fill-values-from-helix-platform",
      "video": {
        "enabled": false,
        "script": "pipeline-kickstart"
      }
    },
    {
      "id": "pipeline-console",
      "topicId": "pipeline-mgmt",
      "order": 30,
      "title": "I want the Jenkins console log for a pipeline",
      "commands": [
        "bash hitt.sh -o helix_onprem_deployment"
      ],
      "notes": [
        "PIPELINE_NAME is the Jenkins job name as shown in the URL (underscores).",
        "For a running build, use follow to stream the console log until the run finishes — see pipeline-console-follow use case.",
        "For Jenkins system log or jenkins-agent node log, use -o jenkins or -o agent (see pipeline-jenkins-logs use case)."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-pipeline-mode.md#view-logs-from-the-deployment-engine--o",
      "video": {
        "enabled": false,
        "script": "pipeline-console"
      }
    },
    {
      "id": "pipeline-console-follow",
      "topicId": "pipeline-mgmt",
      "order": 31,
      "title": "I want to watch/tail a running pipeline build",
      "commands": [
        "bash hitt.sh -o \"follow helix_onprem_deployment\"",
        "bash hitt.sh -o \"follow helix_onprem_deployment 5\""
      ],
      "notes": [
        "Streams the latest build console log until the run finishes (like tail -f). Use double quotes because follow takes multiple words.",
        "Requires a working Deployment Engine login. If the latest build is already complete, the full log is printed once and HITT exits.",
        "Optional trailing number is seconds between polls (default 2). For a one-shot dump of the latest log, use -o helix_onprem_deployment (see pipeline-console use case)."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-pipeline-mode.md#view-logs-from-the-deployment-engine--o",
      "video": {
        "enabled": false,
        "script": "pipeline-console-follow"
      }
    },
    {
      "id": "pipeline-jenkins-logs",
      "topicId": "pipeline-mgmt",
      "order": 32,
      "title": "I want to view the Jenkins system and agent logs",
      "commands": [
        "bash hitt.sh -o jenkins",
        "bash hitt.sh -o agent"
      ],
      "notes": [
        "Requires a working Deployment Engine login.",
        "-o jenkins shows recent messages from the Jenkins controller system log.",
        "-o agent shows the jenkins-agent node log where pipeline steps run.",
        "For the console log from a pipeline job run, use -o with the job name (for example helix_onprem_deployment) — see pipeline-console use case."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-pipeline-mode.md#view-logs-from-the-deployment-engine--o",
      "video": {
        "enabled": false,
        "script": "pipeline-jenkins-logs"
      }
    },
    {
      "id": "pipeline-delete-builds",
      "topicId": "pipeline-mgmt",
      "order": 35,
      "title": "I want to delete jobs from the HELIX_ONPREM_DEPLOYMENT pipeline build history",
      "commands": [
        "bash hitt.sh -k \"delete 42\"",
        "bash hitt.sh -k \"delete 1-50\""
      ],
      "notes": [
        "Requires a working Deployment Engine login and script-console permission on the Deployment Engine.",
        "Deletes one build number (42) or a range (1-50) from HELIX_ONPREM_DEPLOYMENT history. Optional third argument is another Jenkins job name.",
        "Build numbers that do not exist are skipped. This cannot be undone — check build numbers in Jenkins before running delete."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-pipeline-mode.md#delete--remove-builds-from-job-history",
      "video": {
        "enabled": false,
        "script": "pipeline-delete-builds"
      }
    },
    {
      "id": "utility-dbid",
      "topicId": "helix-system-info",
      "order": 25,
      "title": "I want the current IS database ID (DBID) from the cluster",
      "commands": [
        "bash hitt.sh -u \"get dbid\""
      ],
      "notes": [
        "Reads the current DBID from your Helix IS deployment (licensing)."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md",
      "video": {
        "enabled": false,
        "script": "utility-dbid"
      }
    },
    {
      "id": "info-dbversions",
      "topicId": "helix-system-info",
      "order": 27,
      "title": "I want to see the dbVersion for each Helix Service Management release",
      "commands": [
        "bash hitt.sh -i dbversions"
      ],
      "notes": [
        "Prints a tab-separated table of Helix IS release and expected database version (currDbVersion) — the values HITT uses when checking your database during deployment.",
        "No HITT configuration file is required.",
        "Use this when planning an upgrade or comparing your database version to the release you are deploying."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-info-mode.md#dbversions--helix-is-database-version-reference",
      "video": {
        "enabled": false,
        "script": "info-dbversions"
      }
    },
    {
      "id": "utility-get-arlicense",
      "topicId": "helix-system-info",
      "order": 30,
      "title": "I want to see the current IS server license type",
      "commands": [
        "bash hitt.sh -u \"get arlicense\""
      ],
      "notes": [
        "Requires a running Helix IS deployment.",
        "Shows the license type from the IS Server (for example AR Server for a permanent license, or a temporary type before a full license is applied).",
        "To apply a license key, use fix mode arlicense — see the apply AR license use case under Helix IS Management Options."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md#get-arlicense",
      "video": {
        "enabled": false,
        "script": "utility-get-arlicense"
      }
    },
    {
      "id": "utility-get-gsi",
      "topicId": "helix-system-info",
      "order": 32,
      "title": "I want to run an AR GSI command",
      "commands": [
        "bash hitt.sh -u \"get gsi list\"",
        "bash hitt.sh -u \"get gsi 89\"",
        "bash hitt.sh -u \"get gsi server_name\""
      ],
      "notes": [
        "get gsi list prints every AR_SERVER_INFO constant as name : id pairs.",
        "get gsi accepts a numeric id or constant name (case-insensitive; AR_SERVER_INFO_ prefix may be omitted).",
        "Partial suffix match applies when the prefix is omitted; ambiguous matches return an error — use list or a numeric id."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md#get-gsi",
      "video": {
        "enabled": false,
        "script": "utility-get-gsi"
      }
    },
    {
      "id": "utility-get-rx-user-group",
      "topicId": "helix-system-info",
      "order": 33,
      "title": "I want to look up an Innovation Suite user or group",
      "commands": [
        "bash hitt.sh -u \"get user Demo\"",
        "bash hitt.sh -u \"get group Asset Viewer\""
      ],
      "notes": [
        "get user USERNAME calls the RX application user API and prints the raw JSON record.",
        "get group GROUPNAME calls the RX application group API and prints the raw JSON record."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md#get-user-and-get-group",
      "video": {
        "enabled": false,
        "script": "utility-get-rx-user-group"
      }
    },
    {
      "id": "utility-jwt",
      "topicId": "helix-system-info",
      "order": 35,
      "title": "I want an AR-JWT token for the IS REST API",
      "commands": [
        "bash hitt.sh -u \"get jwt\"",
        "bash hitt.sh -u \"get jwt myuser\""
      ],
      "notes": [
        "Default user is hannah_admin with password resolved from the cluster when no user is given.",
        "With a username only, password is prompted if not passed as a second argument."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md",
      "video": {
        "enabled": false,
        "script": "utility-jwt"
      }
    },
    {
      "id": "utility-check-arservers",
      "topicId": "helix-system-info",
      "order": 40,
      "title": "I want to check the status of the IS platform pods",
      "commands": [
        "bash hitt.sh -u \"check arservers\""
      ],
      "notes": [
        "Prints a table of each Helix IS platform pod: pod name, whether the platform container is ready in Kubernetes (K8s Status), and whether the AR Server readiness check passed inside the pod (AR Status).",
        "Pods that are not Kubernetes-ready show AR Status as skipped — HITT does not run the in-pod check until the container is ready.",
        "The same check runs automatically during post-is and upgrade-is when Helix IS is deployed."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md#check-arservers",
      "video": {
        "enabled": false,
        "script": "utility-check-arservers"
      }
    },
    {
      "id": "utility-check-probe",
      "topicId": "helix-system-info",
      "order": 45,
      "title": "I want to see the output of a pod's readiness or liveness probe",
      "commands": [
        "bash hitt.sh -u \"check readiness PODNAME\"",
        "bash hitt.sh -u \"check liveness PODNAME\""
      ],
      "notes": [
        "Replace PODNAME with the pod you are troubleshooting. HITT finds it in your Helix IS, Helix Platform, or Deployment Engine namespace and runs the probe URL from inside the cluster.",
        "You see the probe URL, then the response. JSON is shown in a readable format; if the body is empty, the HTTP status code is shown instead.",
        "If the pod name exists in more than one namespace, or the pod has more than one container, HITT asks you to choose."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md#check-liveness-podname--check-readiness-podname",
      "video": {
        "enabled": false,
        "script": "utility-check-probe"
      }
    },
    {
      "id": "utility-check-cert",
      "topicId": "helix-is-mgmt",
      "order": 27,
      "title": "I want to check that a certificate (pem) file is valid for use with Helix aliases",
      "commands": [
        "bash hitt.sh -u \"check cert /path/to/cert.pem\""
      ],
      "notes": [
        "Checks each certificate in the PEM file is valid and not expired. HITT warns if a certificate expires within four weeks.",
        "Tests secure HTTPS connections to your Helix Platform load balancer hostname and your Helix IS service hostnames.",
        "Use this before addcert when you want to confirm the file before updating the cacerts secret — see fix-addcert use case."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md#check-cert-pathtocertpem",
      "video": {
        "enabled": false,
        "script": "utility-check-cert"
      }
    },
    {
      "id": "fix-addcert",
      "topicId": "helix-is-mgmt",
      "order": 28,
      "title": "I want to add new certificates for use by pods in the Helix IS namespace",
      "commands": [
        "bash hitt.sh -f \"addcert /path/to/custom-certs.pem\""
      ],
      "notes": [
        "Requires Helix IS namespace configured in HITT and the cacerts secret in that namespace.",
        "PEM file may contain one or more certificates. Expired certificates are rejected; certificates expiring within 4 weeks show a warning but the command continues.",
        "HITT downloads the current cacerts keystore, adds the new certificates, validates the result, then asks you to confirm before updating the secret.",
        "To replace the entire cacerts file instead, use fix mode cacerts — see fix-cacerts use case."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-fix-mode.md#addcert-certificatespem---add-pem-certificates-to-the-is-cacerts-secret",
      "video": {
        "enabled": false,
        "script": "fix-addcert"
      }
    },
    {
      "id": "fix-addcert-git",
      "topicId": "helix-is-mgmt",
      "order": 29,
      "title": "I want to add my custom certificates to the cacerts keystore in git",
      "commands": [
        "bash hitt.sh -f \"addcert /path/to/custom-certs.pem git\""
      ],
      "notes": [
        "Requires Helix IS namespace configured in HITT and access to the ITSM installer git repository (via the Deployment Engine).",
        "PEM file may contain one or more certificates. Expired certificates are rejected; certificates expiring within 4 weeks show a warning but the command continues.",
        "HITT updates the default cacerts in the ITSM installer repository, validates the keystore, then asks you to confirm before committing and pushing.",
        "Use this when preparing certificates for a future HELIX_ONPREM_DEPLOYMENT run. To update the live cacerts secret in the cluster, use addcert without git — see fix-addcert use case."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-fix-mode.md#addcert-certificatespem-git---add-pem-certificates-to-pipelinetaskscacerts-in-git",
      "video": {
        "enabled": false,
        "script": "fix-addcert-git"
      }
    },
    {
      "id": "fix-cacerts",
      "topicId": "helix-is-mgmt",
      "order": 30,
      "title": "I want to replace the Helix IS cacerts secret with a new keystore file",
      "commands": [
        "bash hitt.sh -f \"cacerts /path/to/newcacertsfile\""
      ],
      "notes": [
        "You are prompted to confirm when the new file validates."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-fix-mode.md",
      "video": {
        "enabled": false,
        "script": "fix-cacerts"
      }
    },
    {
      "id": "fix-arlicense",
      "topicId": "helix-is-mgmt",
      "order": 40,
      "title": "I want to apply an AR / Innovation Suite license to the current system",
      "commands": [
        "bash hitt.sh -f \"arlicense BRD-123456\"",
        "bash hitt.sh -f \"arlicense LTD-761066 28-Apr-27\""
      ],
      "notes": [
        "Optional expiry uses DD-Mon-YY format when required for temporary keys.",
        "Connects to the server and applies the license using the AR REST API."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-fix-mode.md",
      "video": {
        "enabled": false,
        "script": "fix-arlicense"
      }
    },
    {
      "id": "utility-gendbid",
      "topicId": "helix-is-mgmt",
      "order": 50,
      "title": "I want to generate a DBID string before deployment (from DB type and names)",
      "commands": [
        "bash hitt.sh -u \"gendbid mssql my-db-server.example.com arsystem\""
      ],
      "notes": [
        "DB_TYPE is one of: mssql, oracle, postgres.",
        "This does not call the cluster; it only computes the ID from the three values."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md",
      "video": {
        "enabled": false,
        "script": "utility-gendbid"
      }
    },
    {
      "id": "fix-addgptcert",
      "topicId": "helix-is-mgmt",
      "order": 35,
      "title": "I want to add certificates to the Helix IS gpt-cacerts PEM trust bundle",
      "commands": [
        "bash hitt.sh -f \"addgptcert /path/to/custom-certs.pem\"",
        "bash hitt.sh -f \"addgptcert /path/to/custom-certs.pem git\""
      ],
      "notes": [
        "Merges into the multi-certificate PEM in the gpt-cacerts secret (key cacerts), or with git into pipeline/tasks/gpt-certs.",
        "Skips certificates already present (SHA-256 fingerprint). Errors if the secret or git file is missing.",
        "Unlike addcert, this does not use a Java keystore."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-fix-mode.md#addgptcert-certificatespem",
      "video": {
        "enabled": false,
        "script": "fix-addgptcert"
      }
    },
    {
      "id": "fix-boost",
      "topicId": "helix-is-mgmt",
      "order": 55,
      "title": "I want to temporarily double CPU and memory requests on a running Helix pod",
      "commands": [
        "bash hitt.sh -f \"boost platform-admin-0\"",
        "bash hitt.sh -f \"boost platform-admin-0 my-is-namespace\""
      ],
      "notes": [
        "If the namespace is omitted, HITT searches the configured IS, HP and CDE namespaces; a namespace you pass must be one of those.",
        "Uses in-place Pod resize on one container (a menu is shown if the pod has more than one); does not change the Deployment or StatefulSet.",
        "Requires kubectl v1.32+ and a cluster that supports the Pod resize subresource (typically Kubernetes 1.33+).",
        "A later pod roll reverts resources to the owner’s configured values."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-fix-mode.md#boost-podname-namespace",
      "video": {
        "enabled": false,
        "script": "fix-boost"
      }
    },
    {
      "id": "fix-sat",
      "topicId": "helix-is-mgmt",
      "order": 60,
      "title": "I want to create the role and role binding for the IS Support Assistant Tool",
      "commands": [
        "bash hitt.sh -f sat"
      ],
      "notes": [
        "Creates the required role and role binding in the Helix IS namespace when SAT was deployed without SUPPORT_ASSISTANT_CREATE_ROLE."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-fix-mode.md",
      "video": {
        "enabled": false,
        "script": "fix-sat"
      }
    },
    {
      "id": "info-cluster-status",
      "topicId": "helix-system-info",
      "order": 10,
      "title": "I want to see information about my cluster resources",
      "commands": [
        "bash hitt.sh -i cluster"
      ],
      "notes": [
        "Prints Kubernetes/OpenShift version and a node summary table: allocatable CPU (cores) and memory (Gi), allocated pod resource requests from Running pods only (CPU in cores, memory in Gi) with remaining allocatable memory in parentheses, total and actually used ephemeral storage from kubelet stats (Gi), actual usage percentages (when metrics-server is available), node health/conditions, pod run/bad/crash counts, OOM kills, and container runtime.",
        "Info mode is under development; use bash hitt.sh -i help or README-info-mode.md for full environment summary (-i full) and other options."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-info-mode.md",
      "video": {
        "enabled": true,
        "script": "info-cluster-status",
        "voice": "azure_ryan_chat"
      }
    },
    {
      "id": "info-node-pods",
      "topicId": "helix-system-info",
      "order": 12,
      "title": "I want to see pod resource usage on a specific node",
      "commands": [
        "bash hitt.sh -i node",
        "bash hitt.sh -i \"node <node-name>\""
      ],
      "notes": [
        "Lists pods scheduled on a node with requests, limits, current CPU/memory usage (when metrics-server is available), and actual ephemeral storage used from kubelet stats.",
        "Omit the node name to pick from an interactive menu of cluster nodes. Does not require hitt.conf."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-info-mode.md#node--per-pod-resource-usage",
      "video": {
        "enabled": false,
        "script": "info-node-pods"
      }
    },
    {
      "id": "info-namespace",
      "topicId": "helix-system-info",
      "order": 14,
      "title": "I want to display information about a specific namespace",
      "commands": [
        "bash hitt.sh -i ns",
        "bash hitt.sh -i \"ns <namespace>\""
      ],
      "notes": [
        "Shows whether the namespace is active, how old it is, and when it was created. Lists each pod with CPU and memory requests, limits, and current use (when metrics-server is available), plus temporary storage use where available.",
        "When the namespace has resource quotas, shows each limit, how much is in use, and how much is still free; otherwise reports that no quotas apply.",
        "Omit the namespace name to pick from an interactive menu."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-info-mode.md#ns--namespace-summary",
      "video": {
        "enabled": false,
        "script": "info-namespace"
      }
    },
    {
      "id": "info-helix-namespaces",
      "topicId": "helix-system-info",
      "order": 15,
      "title": "I want to see the Helix namespaces and application versions in my cluster",
      "commands": [
        "bash hitt.sh -i helix"
      ],
      "notes": [
        "Scans all namespaces and lists Helix Platform, Helix IS, containerized Deployment Engine, and Helix Logging namespaces.",
        "Shows a version per namespace when HITT can read one from the cluster. Helix Logging lists the namespace name only.",
        "Lightweight alternative to -i full — no interactive prompts and no info.json."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-info-mode.md#helix--helix-namespace-scan",
      "video": {
        "enabled": false,
        "script": "info-helix-namespaces"
      }
    },
    {
      "id": "info-helix-environment",
      "topicId": "helix-system-info",
      "order": 20,
      "title": "I want to display information about my Helix environment",
      "commands": [
        "bash hitt.sh -i full"
      ],
      "notes": [
        "Prints a BMC Helix Environment Summary: client/cluster versions, node table, ingress controller, Helix Platform (tenants and services), Helix Logging, Deployment Engine (Jenkins), and Helix Service Management when IS is deployed.",
        "Also writes info.json in the current directory. Expect interactive prompts (environment type, live system, tenant, logging namespace when multiple exist).",
        "Use double quotes when -i has multiple words (e.g. bash hitt.sh -i \"node my-node\"). Bare bash hitt.sh -i defaults to full.",
        "Info mode is under development — see README-info-mode.md."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-info-mode.md",
      "video": {
        "enabled": false,
        "script": "info-helix-environment"
      }
    },
    {
      "id": "tctl",
      "topicId": "tctl-options",
      "order": 10,
      "title": "I want to run a simple tctl command without installing tctl locally",
      "commands": [
        "bash hitt.sh -t \"get tenant\"",
        "bash hitt.sh -t \"get tenant 1912102789 -o json\""
      ],
      "notes": [
        "Runs tctl in your Helix Platform environment (same approach as the HELIX_ITSM_INTEROPS pipeline); output prints when it completes.",
        "Not valid for Helix Platform CORE-only deployments (HITT reports an error with guidance).",
        "For a static tctl client config file, use bash hitt.sh -t config instead."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#tctl-mode",
      "video": {
        "enabled": false,
        "script": "tctl"
      }
    },
    {
      "id": "tctl-json-file",
      "topicId": "tctl-options",
      "order": 15,
      "title": "I want to run a tctl command with a JSON input file",
      "commands": [
        "bash hitt.sh -t \"create tenant -f onboarding.json\"",
        "bash hitt.sh -t \"update tenant TENANT_ID -f update-tenant.json\"",
        "bash hitt.sh -t \"create firstuser TENANT_ID -f firstuser.json\""
      ],
      "notes": [
        "Put -f and the file path at the end of the tctl command, still inside the double quotes. The JSON file must exist on the computer where you run HITT.",
        "HITT checks that the file is valid JSON before starting the job in your Helix Platform environment.",
        "run job does not use a JSON file — its -f option is only true or false (force re-run). For that, use bash hitt.sh -t \"run job JOB_NAME -f true\"."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#tctl-mode",
      "video": {
        "enabled": false,
        "script": "tctl-json-file"
      }
    },
    {
      "id": "tctl-config",
      "topicId": "tctl-options",
      "order": 20,
      "title": "I want a tctl client config file",
      "commands": [
        "bash hitt.sh -t config",
        "bash hitt.sh -t config > config"
      ],
      "notes": [
        "Reads settings from the Helix Platform namespace and creates a tctl config file.",
        "SSO login credentials are written to the terminal for use when authenticating tctl.",
        "Requires a full Helix Platform deployment."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#tctl-mode",
      "video": {
        "enabled": false,
        "script": "tctl-config"
      }
    },
    {
      "id": "ar-forms-find-form",
      "topicId": "querying-ar-forms",
      "order": 10,
      "title": "I want to find the name or schemaId of a form",
      "commands": [
        "bash hitt.sh -u \"get forms KEYWORD\"",
        "bash hitt.sh -u \"get forms AR System\""
      ],
      "notes": [
        "KEYWORD is any word or phrase that appears in the form name. For a name with spaces, put the whole command in double quotes as shown in the second example.",
        "HITT connects to your Helix IS environment and prints a table of matching forms with their Schema ID.",
        "If you see too many results, try a more specific keyword. HITT may show a single exact match when your search text matches one form name exactly."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md",
      "video": {
        "enabled": false,
        "script": "ar-forms-find-form"
      }
    },
    {
      "id": "ar-forms-find-fields",
      "topicId": "querying-ar-forms",
      "order": 20,
      "title": "I want to find the names of fields on a form",
      "commands": [
        "bash hitt.sh -u \"get fields SCHEMAID\"",
        "bash hitt.sh -u \"get fields SCHEMAID KEYWORD\""
      ],
      "notes": [
        "SCHEMAID is the numeric ID from the form search (use get forms first if you do not know it).",
        "With only SCHEMAID, HITT lists all fields on that form. Add KEYWORD to narrow the list to field names containing that text (use quotes for multi-word keywords).",
        "Results are shown as a table of field name and field ID."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md",
      "video": {
        "enabled": false,
        "script": "ar-forms-find-fields"
      }
    },
    {
      "id": "ar-sql-run-query",
      "topicId": "querying-ar-forms",
      "order": 30,
      "title": "I want to run a SQL query against AR forms",
      "commands": [
        "bash hitt.sh -u \"sql select [name],[Schema ID] from [AR System Metadata: arschema] where [name] like '%field%'\"",
        "bash hitt.sh -u \"sql select [Login Name] from [User]\""
      ],
      "notes": [
        "Put the entire command in double quotes: the word sql, then your full SQL query. Use square brackets around AR table and column names.",
        "HITT connects to Helix IS the same way as get forms and get fields, then prints JSON on the screen.",
        "Use \"get forms\" and \"get fields\" to verify field names."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md",
      "video": {
        "enabled": false,
        "script": "ar-sql-run-query"
      }
    },
    {
      "id": "ar-sql-save-results",
      "topicId": "querying-ar-forms",
      "order": 40,
      "title": "I want to save SQL query results to a file",
      "commands": [
        "bash hitt.sh -u \"sql select [name],[Schema ID] from [AR System Metadata: arschema] where [name] like '%field%'\" > /tmp/ar-query.json"
      ],
      "notes": [
        "Use the same sql command as a custom query; add > filename to save the JSON response.",
        "To view the saved file as a simple table, use jq and column on the JSON (see README-utility-mode.md for an example)."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md",
      "video": {
        "enabled": false,
        "script": "ar-sql-save-results"
      }
    },
    {
      "id": "utility-secret",
      "topicId": "other-features",
      "order": 10,
      "title": "I want to show the contents of a Kubernetes secret",
      "commands": [
        "bash hitt.sh -u \"get secret SECRET_NAME NAMESPACE\"",
        "bash hitt.sh -u \"get secret SECRET_NAME\""
      ],
      "notes": [
        "With NAMESPACE: searches only that namespace. Without NAMESPACE: searches Helix IS, Platform, and Deployment Engine namespaces configured in HITT. Exactly one match uses that namespace; more than one prompts you to choose.",
        "Printable keys are shown as text; other keys are saved as files in the current directory."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md",
      "video": {
        "enabled": false,
        "script": "utility-secret"
      }
    },
    {
      "id": "utility-configmap-export",
      "topicId": "other-features",
      "order": 25,
      "title": "I want to export the files from a Kubernetes configMap",
      "commands": [
        "bash hitt.sh -u \"get configmap CONFIGMAP_NAME NAMESPACE\"",
        "bash hitt.sh -u \"get configmap CONFIGMAP_NAME\""
      ],
      "notes": [
        "Creates a directory in the current working directory named after the ConfigMap (if that name exists, a numeric suffix is added). Each key in .data and .binaryData is written as a file using the key name.",
        "Binary entries are decoded when written to files.",
        "Without NAMESPACE: searches Helix IS, Platform, and Deployment Engine namespaces configured in HITT (same rules as get secret for one match and multiple matches)."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md",
      "video": {
        "enabled": false,
        "script": "utility-configmap-export"
      }
    },
    {
      "id": "utility-configmap-list-keys",
      "topicId": "other-features",
      "order": 22,
      "title": "I want to list the files stored in a Kubernetes configMap",
      "commands": [
        "bash hitt.sh -v -u \"get configmap CONFIGMAP_NAME NAMESPACE\"",
        "bash hitt.sh -v -u \"get configmap CONFIGMAP_NAME\""
      ],
      "notes": [
        "The global -v (verbose) flag with get configmap lists the key names under .data and .binaryData only; nothing is written to disk.",
        "Without NAMESPACE: searches Helix IS, Platform, and Deployment Engine namespaces configured in HITT (same rules as get configmap without -v)."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md",
      "video": {
        "enabled": false,
        "script": "utility-configmap-list-keys"
      }
    },
    {
      "id": "utility-check-dockerhub-pat",
      "topicId": "other-features",
      "order": 28,
      "title": "I want to validate my Docker Hub Personal Access Token (PAT)",
      "commands": [
        "bash hitt.sh -u \"check pat\"",
        "bash hitt.sh -u \"check pat DOCKERHUB_USERNAME YOUR_PAT\"",
        "bash hitt.sh -u \"check pat DOCKERHUB_USERNAME\""
      ],
      "notes": [
        "Utility mode (-u) with check pat requests a Docker Hub registry token and verifies the PAT has pull scope for a private BMC Helix image repository under your Docker Hub user.",
        "With no arguments, HITT offers Helix Platform registry credentials from your configured Helix Platform namespace, then prompts if needed.",
        "If you omit only the PAT on the command line, HITT prompts for it interactively (hidden input)."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md",
      "video": {
        "enabled": false,
        "script": "utility-check-dockerhub-pat"
      }
    },
    {
      "id": "utility-imagels",
      "topicId": "other-features",
      "order": 29,
      "title": "I want to see the tags of images in a registry server",
      "commands": [
        "bash hitt.sh -u \"imagels ars\"",
        "bash hitt.sh -u \"imagels my-server.example.com/bmchelix/ars\"",
        "skopeo login my-server.example.com"
      ],
      "notes": [
        "Utility mode (-u) with imagels lists tags for a container image repository using skopeo. Output is JSON on stdout.",
        "Install skopeo and run skopeo login against the registry host before HITT (for example skopeo login docker.io or skopeo login your-harbor-host).",
        "Use a short image name for docker.io/bmchelix/IMAGE (for example ars), or a full registry/host/path/repository when the image is on a private registry."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md#imagels-image",
      "video": {
        "enabled": false,
        "script": "utility-imagels"
      }
    },
    {
      "id": "utility-migrate-config",
      "topicId": "other-features",
      "order": 30,
      "title": "I want to migrate values from an existing config file to a new version",
      "commands": [
        "bash hitt.sh -u \"migrate PREVIOUS_FILE NEW_FILE\""
      ],
      "notes": [
        "Copies matching settings from your previous config into a new out-of-the-box file when you upgrade or patch.",
        "Writes NEW_FILE.updated and leaves the original new file unchanged. Names that contain VERSION, and keys that already have the same value, are left as they are.",
        "Use full paths or $HOME/... — a quoted ~ is not expanded."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md#migrate-previous_file-new_file",
      "video": {
        "enabled": false,
        "script": "utility-migrate-config"
      }
    },
    {
      "id": "utility-kubens",
      "topicId": "other-features",
      "order": 31,
      "title": "I want to set the default namespace for kubectl commands",
      "commands": [
        "bash hitt.sh -u \"kubens NAMESPACE\""
      ],
      "notes": [
        "Sets the default namespace on your current kubectl context so later kubectl commands that omit -n use that namespace.",
        "The namespace must already exist in the cluster."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md#kubens-namespace",
      "video": {
        "enabled": false,
        "script": "utility-kubens"
      }
    },
    {
      "id": "utility-get-precheckresults",
      "topicId": "other-features",
      "order": 32,
      "title": "I want to download the HELIX_FULL_STACK_UPGRADE pipeline pre-checker results",
      "commands": [
        "bash hitt.sh -u \"get precheckresults\""
      ],
      "notes": [
        "Downloads results from the pre-checker stage of the HELIX_FULL_STACK_UPGRADE pipeline.",
        "Saves the file as prechecker.tar.gz in the current directory."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README-utility-mode.md#get-precheckresults",
      "video": {
        "enabled": false,
        "script": "utility-get-precheckresults"
      }
    },
    {
      "id": "bundle-status",
      "topicId": "other-features",
      "order": 20,
      "title": "I want an IS bundle deployment status from a bundle ID",
      "commands": [
        "bash hitt.sh -b PACKAGE_ID_FROM_PIPELINE"
      ],
      "notes": [
        "ID is the value from the pipeline STATUS URI (see README example)."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#get-is-bundle-deployment-status",
      "video": {
        "enabled": false,
        "script": "bundle-status"
      }
    },
    {
      "id": "results-suggested-fixes",
      "topicId": "hitt-results",
      "order": 10,
      "title": "I want to see suggested fixes for HITT errors",
      "commands": [
        "bash hitt.sh -m post-is",
        "less hittmsgs.log"
      ],
      "notes": [
        "After any mode run, open hittmsgs.log for cause, impact, and suggested fix text for each ERROR/WARNING (see README Log Files).",
        "The console summary points at message IDs; pair with “long help for a specific message ID” when you need the full text in the terminal."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#log-files",
      "video": {
        "enabled": false,
        "script": "results-suggested-fixes"
      }
    },
    {
      "id": "error-message-help",
      "topicId": "hitt-results",
      "order": 20,
      "title": "I want to see the long help text for a specific HITT message ID",
      "commands": [
        "bash hitt.sh -e 127"
      ],
      "notes": [
        "Use the numeric ID shown in parentheses after ERROR or WARNING, e.g. (127).",
        "Run by itself with no `-m`, `-f`, `-k`, or other action flag — e.g. `bash hitt.sh -e 127` prints cause, impact, and remediation, then exits."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#advanced-cli-options",
      "video": {
        "enabled": false,
        "script": "error-message-help"
      }
    },
    {
      "id": "results-support-bundle",
      "topicId": "hitt-results",
      "order": 30,
      "title": "I want to send HITT output to BMC Helix Support",
      "commands": [
        "bash hitt.sh -m post-is",
        "ls -la hittlogs.zip"
      ],
      "notes": [
        "Run the modes you need first; HITT collects logs into hittlogs.zip (see README).",
        "Attach hittlogs.zip to your support case when BMC asks for diagnostic output."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#log-files",
      "video": {
        "enabled": false,
        "script": "results-support-bundle"
      }
    },
    {
      "id": "results-log-files",
      "topicId": "hitt-results",
      "order": 40,
      "title": "I want to know what log files HITT creates",
      "commands": [
        "ls -la hitt*.log values.log *.log hittlogs.zip 2>/dev/null"
      ],
      "notes": [
        "Common outputs: hitt.log (script output), hittmsgs.log (cause, impact, suggested fix per message), values.log (pre-is when using -p), hittdebug.log, PIPELINE_NAME.log console captures, and hittlogs.zip (bundle for support)."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#log-files",
      "video": {
        "enabled": false,
        "script": "results-log-files"
      }
    },
    {
      "id": "cli-help",
      "topicId": "hitt-help",
      "order": 5,
      "title": "I want help with the HITT command line",
      "commands": [
        "bash hitt.sh -h",
        "bash hitt.sh -h fix",
        "bash hitt.sh -h utility",
        "bash hitt.sh -h pipeline",
        "bash hitt.sh -h info",
        "bash hitt.sh -h override"
      ],
      "notes": [
        "bash hitt.sh -h prints general usage and lists topic-specific help commands.",
        "Each bash hitt.sh -h topic command shows the same summary as that mode’s built-in help (see “I want help with HITT's different modes”).",
        "Use bash hitt.sh -h override for config override switches without opening hitt.conf."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#help",
      "video": {
        "enabled": false,
        "script": "cli-help"
      }
    },
    {
      "id": "verbose-logging",
      "topicId": "hitt-help",
      "order": 10,
      "title": "I want HITT logging to be more verbose",
      "commands": [
        "bash hitt.sh -v -m post-is"
      ],
      "notes": [
        "-v increases verbosity of logging (see README Advanced CLI Options).",
        "Combine with the mode you are troubleshooting."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#advanced-cli-options",
      "video": {
        "enabled": false,
        "script": "verbose-logging"
      }
    },
    {
      "id": "modes-help",
      "topicId": "hitt-help",
      "order": 20,
      "title": "I want help with HITT's different modes",
      "commands": [
        "bash hitt.sh -f help",
        "bash hitt.sh -u help",
        "bash hitt.sh -k help",
        "bash hitt.sh -i help"
      ],
      "notes": [
        "Each command prints the built-in summary for that mode: fix (-f), utility (-u), pipeline (-k), and info (-i help).",
        "Fix mode covers targeted changes such as cacerts, Jenkins credentials, and licensing. Utility mode covers helpers such as get secret, get jwt, and get dbid.",
        "The same summaries are available with bash hitt.sh -h fix, -h utility, -h pipeline, and -h info."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#help",
      "video": {
        "enabled": false,
        "script": "modes-help"
      }
    },
    {
      "id": "debug-trace",
      "topicId": "hitt-help",
      "order": 40,
      "title": "I want HITT debug output",
      "commands": [
        "bash hitt.sh -d -m post-is"
      ],
      "notes": [
        "With default logging (no -l), HITT writes detailed debug output to hitt.log as well as the console.",
        "If you pass -l to disable log files, debug output may not appear—omit -l when you need full debug tracing."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#advanced-cli-options",
      "video": {
        "enabled": false,
        "script": "debug-trace"
      }
    },
    {
      "id": "debug-stop-on-error",
      "topicId": "hitt-help",
      "order": 50,
      "title": "I want debug output and stop on error # for troubleshooting",
      "commands": [
        "bash hitt.sh -d -e 0 -m post-is",
        "bash hitt.sh -d -e 127 -m post-is"
      ],
      "notes": [
        "-e 0 exits the first time stopOnError runs (any logged ERROR or WARNING that invokes it), useful with -d to freeze right after the first failure.",
        "Use a specific ID (e.g. 127) to stop only when that message is raised."
      ],
      "seeAlso": "https://github.com/mwaltersbmc/helix-tools/blob/main/hitt/README.md#advanced-cli-options",
      "video": {
        "enabled": false,
        "script": "debug-stop-on-error"
      }
    }
  ]
};
