#!/usr/bin/env bb
;; Log an isolated Bitwarden.app instance (started with
;; --remote-debugging-port=<port>, BITWARDEN_APPDATA_DIR set, server already
;; set to self-hosted) in to a test account over CDP, through WebAuthn
;; two-step login with a CDP virtual authenticator, and wait for the vault.
;;
;;   BW_EMAIL=... BW_PASSWORD=... [BW_CRED=<cred json>] bb tests/bench/bw_desktop_login.clj <port> [cred.json]
;;
;;   cred: {"rpId": "...", "credentialId": "<b64>", "privateKey": "<b64 PKCS#8>"}
;;
;; The page may be at the email, master-password or two-step step. The password is
;; typed with Input.insertText (it never appears in a script). Prints the
;; milliseconds from "Log in" to the vault list. Never point this at a real
;; account: it is for the test fixtures on the test server only.
(require '[babashka.http-client.websocket :as ws] '[babashka.http-client :as http]
         '[cheshire.core :as json] '[clojure.string :as str])
(import '(java.util.concurrent LinkedBlockingQueue TimeUnit))
(def debug? (seq (System/getenv "BW_DEBUG")))
(defn log [where {:keys [method params]}]
  ;; assertions and console errors, without key material
  (when (and debug? (or (= method "WebAuthn.credentialAsserted")
                        (and (#{"Runtime.consoleAPICalled"} method) (#{"error" "warning"} (:type params)))
                        (and (= method "Log.entryAdded") (= "error" (-> params :entry :level)))
                        (= method "Runtime.exceptionThrown")))
    (binding [*out* *err*]
      (println where method
               (case method
                 "WebAuthn.credentialAsserted" (str "signCount " (-> params :credential :signCount))
                 "Runtime.consoleAPICalled" (subs (str (mapv #(or (:value %) (:description %)) (:args params))) 0 (min 300 (count (str (mapv #(or (:value %) (:description %)) (:args params))))))
                 "Log.entryAdded" (-> params :entry :text)
                 "Runtime.exceptionThrown" (-> params :exceptionDetails :exception :description str (subs 0 200))
                 "")))))
(defn die [& xs] (binding [*out* *err*] (apply println "bw_desktop_login:" xs)) (System/exit 1))
(let [[port cred-file] *command-line-args*
      email (or (System/getenv "BW_EMAIL") (die "BW_EMAIL unset"))
      password (or (System/getenv "BW_PASSWORD") (die "BW_PASSWORD unset"))
      cred (some-> (or (System/getenv "BW_CRED") (some-> cred-file slurp)) (json/parse-string true))
      page (->> (json/parse-string (:body (http/get (str "http://127.0.0.1:" port "/json/list"))) true)
                (filter #(= "page" (:type %))) first)
      pending (atom {}) ids (atom 0) buf (StringBuilder.)
      conn (ws/websocket {:uri (:webSocketDebuggerUrl page)
                          :on-message (fn [_ d last?] (.append buf d)
                                        (when last? (let [m (json/parse-string (str buf) true)] (.setLength buf 0)
                                                      (if-let [pr (some->> (:id m) (get @pending))] (deliver pr m)
                                                        (log "page" m)))))})
      cmd (fn [method params]
            (let [id (swap! ids inc) pr (promise)]
              (swap! pending assoc id pr)
              (ws/send! conn (json/generate-string {:id id :method method :params params}))
              (let [r (deref pr 20000 {:error {:message "timeout"}})]
                (when (:error r) (die method (-> r :error :message)))
                (:result r))))
      js (fn [expr] (-> (cmd "Runtime.evaluate" {:expression expr :returnByValue true :awaitPromise true}) :result :value))
      text (fn [] (or (js "document.body.innerText") ""))
      until (fn [what ms f] (let [end (+ (System/currentTimeMillis) ms)]
                              (loop [] (or (f) (if (> (System/currentTimeMillis) end) (die "timed out waiting for" what (str "\n" (subs (text) 0 (min 400 (count (text)))))) (do (Thread/sleep 200) (recur)))))))
      click (fn [label] (js (str "(()=>{const b=[...document.querySelectorAll('button')].find(b=>b.innerText.trim()==" (json/generate-string label) " && b.offsetParent); if(!b) return false; b.click(); return true})()")))]
  (cmd "Runtime.enable" {}) (cmd "Log.enable" {})
  (def two-step? #(re-find #"(?i)verify your identity" (text)))
  (def vault? #(re-find #"(?i)all items|all vaults|my vault" (text)))
  ;; a virtual authenticator on the page's session does not reach the
  ;; connector, an out-of-process iframe with its own CDP target: it goes on
  ;; that target's session, which stays open until the vault shows
  (defn iframe-authenticator []
    (let [frame (until "the connector iframe" 15000
                       #(->> (json/parse-string (:body (http/get (str "http://127.0.0.1:" port "/json/list"))) true)
                             (filter (fn [t] (and (= "iframe" (:type t)) (str/includes? (:url t) "webauthn-connector")))) first))
          fpending (atom {}) fids (atom 0) fbuf (StringBuilder.)
          fconn (ws/websocket {:uri (:webSocketDebuggerUrl frame)
                               :on-message (fn [_ d last?] (.append fbuf d)
                                             (when last? (let [m (json/parse-string (str fbuf) true)] (.setLength fbuf 0)
                                                           (if-let [pr (some->> (:id m) (get @fpending))] (deliver pr m)
                                                             (log "iframe" m)))))})
          fcmd (fn [method params]
                 (let [id (swap! fids inc) pr (promise)]
                   (swap! fpending assoc id pr)
                   (ws/send! fconn (json/generate-string {:id id :method method :params params}))
                   (let [r (deref pr 20000 {:error {:message "timeout"}})]
                     (when (:error r) (die "iframe" method (-> r :error :message)))
                     (:result r))))]
      (fcmd "Runtime.enable" {}) (fcmd "Log.enable" {})
      (fcmd "WebAuthn.enable" {:enableUI false})
      (let [auth (:authenticatorId (fcmd "WebAuthn.addVirtualAuthenticator"
                                         {:options {:protocol "ctap2" :transport "usb" :hasResidentKey false :hasUserVerification true
                                                    :isUserVerified true :automaticPresenceSimulation true}}))]
        (fcmd "WebAuthn.addCredential" {:authenticatorId auth
                                        :credential {:credentialId (:credentialId cred) :isResidentCredential false
                                                     :rpId (:rpId cred) :privateKey (:privateKey cred) :signCount (quot (System/currentTimeMillis) 1000)}}))
      ;; the request it started before the authenticator existed never ends:
      ;; reload it from inside (the iframe keeps its target, so the authenticator)
      (fcmd "Runtime.evaluate" {:expression "location.reload()"})
      fconn))
  (when (js "!!document.getElementById('email') && !!document.getElementById('email').offsetParent")
    (js (str "(()=>{const i=document.getElementById('email'); i.focus(); i.value=" (json/generate-string email)
             "; i.dispatchEvent(new Event('input',{bubbles:true}))})()"))
    (click "Continue"))
  (let [t0 (System/currentTimeMillis)]
    (when-not (two-step?)
      (until "the master password field" 15000 #(js "!!document.getElementById('masterPassword') && !!document.getElementById('masterPassword').offsetParent"))
      (js "document.getElementById('masterPassword').focus()")
      (cmd "Input.insertText" {:text password})
      (click "Log in")
      (until "two-step login or the vault" 60000 #(or (two-step?) (vault?))))
    (when (two-step?)
      (when-not cred (die "two-step login asked for, no credential given"))
      (let [fconn (iframe-authenticator)]
        (until "the vault" 120000 vault?)
        (try (ws/close! fconn) (catch Exception _))))
    (until "the vault" 120000 vault?)
    (println "vault open after" (- (System/currentTimeMillis) t0) "ms")
    (ws/close! conn)))
