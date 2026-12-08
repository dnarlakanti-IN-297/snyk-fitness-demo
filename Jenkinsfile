// Multibranch pipeline: Build + Test -> Snyk Open Source scan -> publish SARIF to CloudBees Unify -> image -> Helm deploy.
// Fictional demo. App adapted from the income sample (Income-single-pipeline/fitness-single-pipeline-tracker).
// Requires Jenkins credentials: dnarlakanti-snyk-token (Secret text), nexus-repo-credentials (Username/Password),
// dnarlakanti-unify-api-token (Secret text, only for the Run API fallback).
// Unify publish: native registerSecurityScan (documented for Multibranch, scanner "Snyk" is in the supported list),
// with the Unify Run API as fallback when the native step fails (it returned 404 errorCode=5 in earlier tests).

pipeline {
  agent {
    kubernetes {
      yaml '''
apiVersion: v1
kind: Pod
metadata:
  labels:
    jenkins: agent
spec:
  serviceAccountName: jenkins-agents
  containers:
  - name: jnlp
    resources:
      requests: {cpu: 10m, memory: 256Mi}
      limits: {cpu: 500m, memory: 512Mi}
  - name: maven
    image: maven:3.9-eclipse-temurin-17
    command: ["sleep"]
    args: ["99d"]
    resources:
      requests: {cpu: 100m, memory: 512Mi}
      limits: {cpu: "2", memory: 2Gi}
    volumeMounts:
    - {name: m2, mountPath: /root/.m2}
  - name: kaniko
    image: gcr.io/kaniko-project/executor:debug
    command: ["sleep"]
    args: ["99d"]
    resources:
      requests: {cpu: 50m, memory: 256Mi}
  - name: helm
    image: alpine/k8s:1.29.2
    command: ["sleep"]
    args: ["99d"]
    resources:
      requests: {cpu: 10m, memory: 64Mi}
  volumes:
  - {name: m2, emptyDir: {}}
'''
    }
  }
  options {
    buildDiscarder(logRotator(numToKeepStr: '10'))
    timeout(time: 40, unit: 'MINUTES')
  }
  parameters {
    booleanParam(name: 'DEPLOY', defaultValue: false, description: 'Run the Helm deploy stage')
    string(name: 'SNYK_ORG', defaultValue: '', description: 'Snyk organization slug (empty = default org of the token)')
    string(name: 'COMPONENT_ID', defaultValue: 'REPLACE_WITH_UNIFY_COMPONENT_ID', description: 'Unify component id (Run API fallback only)')
    choice(name: 'UNIFY_FORMAT', choices: ['json', 'sarif'], description: 'Report sent to Unify: json = snyk.json (Snyk native JSON), sarif = snyk.sarif')
    booleanParam(name: 'ALLOW_RUN_API_FALLBACK', defaultValue: false, description: 'If the native step fails, retry via the Unify Run API. Keep off while testing the native json path so failures are visible.')
  }
  environment {
    APP_NAME        = 'snyk-fitness-demo'
    SNYK_TOKEN      = credentials('dnarlakanti-snyk-token')
    REGISTRY        = 'nexus-docker.34.75.0.106.nip.io'
    IMAGE_TAG       = "${env.BRANCH_NAME.replaceAll('[^A-Za-z0-9_.-]', '-')}-${env.BUILD_NUMBER}"
    UNIFY_API_BASE  = 'https://api.cloudbees.io'
    DEPLOY_NS       = 'snyk-demo'
  }
  stages {
    stage('Build and test') {
      steps {
        container('maven') {
          sh 'mvn -B clean package -Dmaven.repo.local=/root/.m2/repository'
        }
      }
      post {
        always {
          junit allowEmptyResults: true, testResults: 'target/surefire-reports/*.xml'
          archiveArtifacts artifacts: 'target/*.jar', allowEmptyArchive: true, fingerprint: true
        }
      }
    }
    stage('Snyk scan') {
      steps {
        container('maven') {
          script {
            // exit code: 0 = no issues, 1 = issues found (build UNSTABLE, not failed), 2+ = scan could not run
            def rc = sh(returnStatus: true, script: '''
              set -u
              ARCH=$(uname -m); BIN=snyk-linux; [ "$ARCH" = "aarch64" ] && BIN=snyk-linux-arm64
              mkdir -p .snyk-bin
              curl -sSfL -o .snyk-bin/snyk "https://downloads.snyk.io/cli/stable/$BIN"
              chmod +x .snyk-bin/snyk
              .snyk-bin/snyk --version
              # SNYK_TOKEN is read by the CLI from the environment (bound credential), never printed
              .snyk-bin/snyk test --file=pom.xml ${SNYK_ORG:+--org=$SNYK_ORG} --severity-threshold=low \
                --sarif-file-output=snyk.sarif --json-file-output=snyk.json
              RC=$?
              echo "snyk test exit code: $RC"
              exit $RC
            ''')
            echo "snyk test returned ${rc}"
            if (rc == 1) {
              unstable('Snyk found vulnerabilities (expected for this demo)')
            } else if (rc != 0) {
              error("Snyk scan failed to run (exit ${rc})")
            }
            // creates or updates the project in the Snyk UI (no manual project needed [unverified, check Snyk UI])
            sh '''.snyk-bin/snyk monitor --file=pom.xml ${SNYK_ORG:+--org=$SNYK_ORG} --project-name="${APP_NAME}/${BRANCH_NAME}" || echo "snyk monitor failed (non-fatal)"'''
          }
        }
      }
      post {
        always { archiveArtifacts artifacts: 'snyk.sarif,snyk.json', allowEmptyArchive: true }
      }
    }
    stage('Publish Snyk results to Unify') {
      steps {
        script {
          // Docs: format accepts 'sarif' (default) or 'json'; scanner is required when format is not sarif.
          def fmt    = params.UNIFY_FORMAT ?: 'sarif'
          def report = (fmt == 'json') ? 'snyk.json' : 'snyk.sarif'
          if (!fileExists(report)) { error("${report} not found; Snyk scan did not produce it") }
          sh "ls -l ${report}; head -c 300 ${report}; echo"
          def nativeOk = false
          try {
            def resultBefore = currentBuild.currentResult
            registerSecurityScan(artifacts: report, format: fmt, scanner: 'snykcode', archive: true)
            nativeOk = true
            echo "registerSecurityScan (native) returned: format=${fmt}, file=${report}, build result before=${resultBefore}, after=${currentBuild.currentResult}"
            // Docs: if Unify cannot use the report, the build may be marked UNSTABLE instead of throwing.
            // Snyk findings already set UNSTABLE, so check the console log and Unify for the outcome.
          } catch (e) {
            echo "registerSecurityScan (native) failed: format=${fmt}: ${e.message}"
            if (!params.ALLOW_RUN_API_FALLBACK) { error("Native registerSecurityScan failed for format=${fmt}; fallback disabled") }
            echo '-> using the Unify Run API fallback'
          }
          if (!nativeOk) {
            container('maven') {
              withCredentials([string(credentialsId: 'dnarlakanti-unify-api-token', variable: 'UNIFY_TOKEN')]) {
                def unify = load 'unify-integration.groovy'
                def runId = unify.createRun(params.COMPONENT_ID, env.BRANCH_NAME, env.JOB_NAME, env.BUILD_URL, (env.GIT_COMMIT ?: ''), env.BUILD_NUMBER)
                echo "Unify run id: ${runId}"
                unify.registerSecurityResult(params.COMPONENT_ID, runId, "${env.WORKSPACE}/${report}", 'Snyk', fmt)
                unify.finalizeRun(params.COMPONENT_ID, runId, 'SUCCEEDED')
              }
            }
          }
        }
      }
    }
    stage('Build image') {
      when { expression { params.DEPLOY } }
      steps {
        container('kaniko') {
          withCredentials([usernamePassword(credentialsId: 'nexus-repo-credentials', usernameVariable: 'NEXUS_USER', passwordVariable: 'NEXUS_PASS')]) {
            sh '''
              AUTH=$(printf '%s:%s' "$NEXUS_USER" "$NEXUS_PASS" | base64 | tr -d '\\n')
              mkdir -p /kaniko/.docker
              printf '{"auths":{"%s":{"auth":"%s"}}}' "$REGISTRY" "$AUTH" > /kaniko/.docker/config.json
              /kaniko/executor --context="$(pwd)" --dockerfile=Dockerfile \
                --destination="$REGISTRY/$APP_NAME:$IMAGE_TAG" --insecure --skip-tls-verify
            '''
          }
        }
      }
    }
    stage('Deploy (Helm)') {
      when { expression { params.DEPLOY } }
      steps {
        container('helm') {
          sh '''
            helm upgrade --install "$APP_NAME" k8s/helm-chart -n "$DEPLOY_NS" --create-namespace \
              --set replicaCount=1 --set image.repository="$REGISTRY/$APP_NAME" --set image.tag="$IMAGE_TAG" \
              --set image.pullPolicy=IfNotPresent --set ingress.enabled=false --set service.type=ClusterIP \
              --set resources.requests.cpu=50m --set resources.requests.memory=256Mi \
              --wait --timeout 5m
            kubectl -n "$DEPLOY_NS" get pods -l app=fitness-tracker
          '''
        }
      }
    }
  }
  post {
    // snyk binary was downloaded as root inside the maven container, so remove it from there
    always { container('maven') { sh 'rm -f .snyk-bin/snyk' } }
  }
}
