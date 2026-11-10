#!/usr/bin/env bb
;; Open one of the web vault's real connector pages in headless Chrome and
;; print the bitwarden:// callback URL it navigates to (what
;; ASWebAuthenticationSession hands the GUI).
;;
;;   bb tests/cdp_connector.clj <webauthn-connector-url> <cred.json>
;;       CDP virtual authenticator holding the credential; clicks the
;;       connector's button like a user would
;;   bb tests/cdp_connector.clj <duo-redirect-connector-url>
;;       the page Duo redirects back to; no interaction
;;
;;   cred.json: {"rpId": "...", "credentialId": "<b64>", "privateKey": "<b64 PKCS#8>"}
;;
;; The key's signature counter starts at the current Unix time: a server
;; refuses a counter that did not grow since the key's last use, whichever
;; client (this script, tests/bench/bw_desktop_login.clj) used it.
;;
;; Chrome runs on a throwaway profile; the navigation to bitwarden:// is
;; captured from CDP events and the browser is closed before anything could
;; offer it to LaunchServices (headless Chrome has no external-protocol UI).
(require '[babashka.http-client.websocket :as ws]
         '[babashka.http-client :as http]
         '[babashka.process :as p]
         '[babashka.fs :as fs]
         '[cheshire.core :as json]
         '[clojure.string :as str])
(import '(java.util.concurrent LinkedBlockingQueue TimeUnit))

(def chrome "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
(def debug? (seq (System/getenv "CDP_DEBUG")))

(defn die [& xs] (binding [*out* *err*] (apply println "cdp_connector:" xs)) (System/exit 1))

(let [[url cred-file] *command-line-args*
      _ (when-not url (die "usage: cdp_connector.clj <connector-url> [cred.json]"))
      cred (some-> cred-file slurp (json/parse-string true))
      profile (str (fs/create-temp-dir {:prefix "bwcui-chrome-"}))
      proc (p/process [chrome "--headless=new" "--remote-debugging-port=0"
                       (str "--user-data-dir=" profile) "--no-first-run"
                       "--no-default-browser-check" "--disable-extensions" "--disable-sync"
                       "--window-size=1024,1400" "--password-store=basic" "--use-mock-keychain" "about:blank"]
                      {:out :discard :err :discard})
      cleanup (fn [] (p/destroy-tree proc) @proc (fs/delete-tree profile))
      port (loop [n 0]
             (let [f (fs/file profile "DevToolsActivePort")]
               (cond (and (fs/exists? f) (seq (slurp f))) (first (str/split-lines (slurp f)))
                     (> n 100) (do (cleanup) (die "Chrome did not start"))
                     :else (do (Thread/sleep 100) (recur (inc n))))))
      page (->> (json/parse-string (:body (http/get (str "http://127.0.0.1:" port "/json/list"))) true)
                (filter #(= "page" (:type %))) first)
      pending (atom {}), ids (atom 0), events (LinkedBlockingQueue.), buf (StringBuilder.)
      conn (ws/websocket {:uri (:webSocketDebuggerUrl page)
                          :on-message (fn [_ data last?]
                                        (.append buf data)
                                        (when last?
                                          (let [m (json/parse-string (str buf) true)]
                                            (.setLength buf 0)
                                            (when debug? (binding [*out* *err*] (println "<<" (subs (str m) 0 (min 300 (count (str m)))))))
                                            (if-let [pr (some->> (:id m) (get @pending))]
                                              (deliver pr m)
                                              (.put events m)))))})
      cmd (fn [method params]
            (let [id (swap! ids inc) pr (promise)]
              (swap! pending assoc id pr)
              (ws/send! conn (json/generate-string {:id id :method method :params params}))
              (let [r (deref pr 20000 {:error {:message "timeout"}})]
                (when (:error r) (cleanup) (die method (-> r :error :message)))
                (:result r))))
      wait (fn [pick ms]
             ;; first non-nil (pick event) within ms
             (let [deadline (+ (System/currentTimeMillis) ms)]
               (loop []
                 (let [left (- deadline (System/currentTimeMillis))
                       e (when (pos? left) (.poll events left TimeUnit/MILLISECONDS))]
                   (cond (nil? e) nil
                         (pick e) (pick e)
                         :else (recur))))))
      callback? #(when (and (string? %) (str/starts-with? (str/lower-case %) "bitwarden://")) %)
      callback-of (fn [{:keys [method params]}]
                    (case method
                      "Page.frameRequestedNavigation" (callback? (:url params))
                      "Page.frameNavigated" (callback? (-> params :frame :url))
                      "Log.entryAdded" (some->> (-> params :entry :text) (re-find #"bitwarden://\S+") (str/replace-first #"['\".]+$" ""))
                      nil))]
  (try
    (cmd "Page.enable" {})
    (cmd "Log.enable" {})
    (cmd "Runtime.enable" {})
    (when cred
     (cmd "WebAuthn.enable" {:enableUI false})
     (let [auth (:authenticatorId (cmd "WebAuthn.addVirtualAuthenticator"
                                      {:options {:protocol "ctap2" :transport "usb"
                                                 :hasResidentKey false :hasUserVerification true
                                                 :isUserVerified true :automaticPresenceSimulation true}}))]
      (cmd "WebAuthn.addCredential" {:authenticatorId auth
                                     :credential {:credentialId (:credentialId cred) :isResidentCredential false
                                                  :rpId (:rpId cred) :privateKey (:privateKey cred) :signCount (quot (System/currentTimeMillis) 1000)}})))
    (cmd "Page.navigate" {:url url})
    (if-not cred
     ;; Duo leg: the redirect connector navigates on its own
     (if-let [cb (wait callback-of 30000)] (println cb) (die "no bitwarden:// navigation within 30s"))
     (do
    (or (wait #(= "Page.loadEventFired" (:method %)) 20000) (die "connector page did not load"))
    ;; the mobile connector waits for a click (no auto-start outside Safari);
    ;; click the button like a user would, once its handler is attached
    (let [rect (loop [n 0]
                 (let [r (-> (cmd "Runtime.evaluate"
                                  {:expression "(() => { const b = document.getElementById('webauthn-button');
                                                  if (!b || !b.onclick) return null; b.scrollIntoView({block: 'center'});
                                                  const r = b.getBoundingClientRect();
                                                  return JSON.stringify({x: r.x + r.width / 2, y: r.y + r.height / 2, text: b.innerText}); })()"
                                   :returnByValue true})
                             :result :value)]
                   (cond r (json/parse-string r true)
                         (> n 50) (die "connector button never became active")
                         :else (do (Thread/sleep 100) (recur (inc n))))))]
      (when debug? (binding [*out* *err*] (println "button:" rect)))
      (doseq [t ["mousePressed" "mouseReleased"]]
        (cmd "Input.dispatchMouseEvent" {:type t :x (:x rect) :y (:y rect) :button "left" :clickCount 1})))
    (if-let [cb (wait callback-of 30000)]
      (println cb)
      (die "no bitwarden:// navigation within 30s"))))
    (finally
      (try (ws/close! conn) (catch Exception _))
      (cleanup))))
