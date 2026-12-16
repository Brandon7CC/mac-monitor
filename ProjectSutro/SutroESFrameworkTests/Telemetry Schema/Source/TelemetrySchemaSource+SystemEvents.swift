//
//  TelemetrySchemaSource+SystemEvents.swift
//  SutroESFrameworkTests
//
//  Created by Brandon Dalton on 10/5/26.
//

import EndpointSecurity
import Foundation
@testable import SutroESFramework


// MARK: - System events
extension TelemetrySchemaSource {
    /// Login, OpenSSH, kernel, authorization, MDM, background task, XProtect, XPC, socket, TCC, Gatekeeper and
    /// pseudoterminal events.
    static var systemEvents: [SchemaEvent] {
        loginEvents + securityEvents + [
            event(ES_EVENT_TYPE_NOTIFY_IOKIT_OPEN, "An IOKit device opened: es_event_iokit_open_t.", [
                eslogger("user_client_type", .integer),
                eslogger("user_client_class", .string),
                eslogger("parent_path", .nullable(.string),
                         "null when Endpoint Security gives none, or in a record from Mac Monitor before 3.0.0, which "
                         + "left out an empty one.",
                         absent: Absence("the message's version is before 10 (macOS 26)")),
                eslogger("parent_registry_id", .nullable(.integer),
                         "Unsigned. null in a record from Mac Monitor before 3.0.0, which left it out with an empty "
                         + "`parent_path`.",
                         absent: Absence("the message's version is before 10 (macOS 26)")),
                enrichment("parent_class", .nullable(.string),
                           "The class of the service being opened, read from the IOKit registry of the Mac that "
                           + "recorded the event, when it recorded it (IOObjectGetClass): IOSurfaceRoot. The service "
                           + "is found by `parent_path` when the entry it finds has the `parent_registry_id`, else by "
                           + "`parent_registry_id`, as siblings can share a path. null "
                           + "before message version 10 (macOS 26), when the service is no longer in the registry, and "
                           + "when the event wasn't recorded by Mac Monitor 3.1.0 or later (an eslogger trace, or one "
                           + "exported before 3.1.0, opened and exported again): the registry is read only at "
                           + "capture, never when a trace is opened. Since telemetry 1.1.0."),
                enrichment("driver_bundle_id", .nullable(.string),
                           "The bundle ID of the service's driver, read from the IOKit registry with `parent_class`: "
                           + "the service's CFBundleIdentifier property, from the personality it matched (a kext's, or "
                           + "a DriverKit extension's own), else that of the nearest provider that has one, the driver "
                           + "that published it: com.apple.iokit.IOSurface. When that names an Apple bundle, or none, "
                           + "and a third-party kext defines the service's class "
                           + "(IOObjectCopyBundleIdentifierForClass), "
                           + "it's that kext, so a kext can't pass as Apple by setting the property. null as "
                           + "`parent_class` is, and when neither source names one. Since telemetry 1.1.0."),
            ]),
            event(ES_EVENT_TYPE_NOTIFY_XPC_CONNECT, "An XPC connection: es_event_xpc_connect_t.", [
                eslogger("service_name", .string),
            ] + named("service_domain_type", "The es_xpc_domain_type_t.", XPCConnectEvent.domainTypeNames)),
            event(ES_EVENT_TYPE_NOTIFY_UIPC_BIND, "A Unix domain socket bound: es_event_uipc_bind_t.", [
                eslogger("dir", .ref("file")), eslogger("filename", .string), eslogger("mode", .integer),
            ]),
            event(ES_EVENT_TYPE_NOTIFY_UIPC_CONNECT, "A Unix domain socket connected: es_event_uipc_connect_t.", [
                eslogger("file", .ref("file")),
            ] + named("domain", "The socket's domain.", socketDomainNames, open: true)
              + named("type", "The socket's type.", socketTypeNames)
              + named("protocol", "The socket's protocol.", socketProtocolNames, open: true)),
            event(ES_EVENT_TYPE_NOTIFY_PTY_GRANT, "A pseudoterminal granted: es_event_pty_grant_t.", [
                eslogger("dev", .integer),
            ]),
            launchItem(ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD,
                       "A background task added: es_event_btm_launch_item_add_t.",
                       [eslogger("executable_path", .nullable(.string))]),
            launchItem(ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_REMOVE,
                       "A background task removed: es_event_btm_launch_item_remove_t.", []),
            event(ES_EVENT_TYPE_NOTIFY_XP_MALWARE_DETECTED, "XProtect found malware: es_event_xp_malware_detected_t.", [
                eslogger("signature_version", .string), eslogger("malware_identifier", .string),
                eslogger("incident_identifier", .string), eslogger("detected_path", .string),
                eslogger("detected_executable", .nullable(.string), "null before message version 10."),
            ]),
            event(ES_EVENT_TYPE_NOTIFY_XP_MALWARE_REMEDIATED,
                  "XProtect remediated malware: es_event_xp_malware_remediated_t.", [
                eslogger("signature_version", .string), eslogger("malware_identifier", .string),
                eslogger("incident_identifier", .string), eslogger("action_type", .string),
                eslogger("success", .boolean), eslogger("result_description", .string),
                eslogger("remediated_path", .nullable(.string)),
                eslogger("remediated_process_audit_token", .nullable(.ref("audit_token"))),
            ]),
        ]
    }
    
    /// Login, login window and OpenSSH events.
    private static var loginEvents: [SchemaEvent] {
        let session = { (type: es_event_type_t, description: String) in
            event(type, description, [eslogger("username", .string),
                                      eslogger("graphical_session_id", .integer, "Unsigned.")])
        }
        return [
            event(ES_EVENT_TYPE_NOTIFY_LOGIN_LOGIN, "A login with /usr/bin/login: es_event_login_login_t.", [
                eslogger("success", .boolean),
                eslogger("failure_message", .nullable(.string)),
                eslogger("username", .string),
                enrichment("has_uid", .boolean, "Whether `uid` is known."),
                eslogger("uid", .nullable(.integer)),
                enrichment("uid_human", .string, "The name of `uid`, or Unknown."),
            ]),
            session(ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOGIN, "A login window login: es_event_lw_session_login_t."),
            session(ES_EVENT_TYPE_NOTIFY_LW_SESSION_UNLOCK, "A login window unlock: es_event_lw_session_unlock_t."),
            authentication,
            event(ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGIN, "An OpenSSH login: es_event_openssh_login_t.", [
                eslogger("success", .boolean),
            ] + named("result_type", "The es_openssh_login_result_type_t.", SSHLoginEvent.resultTypeNames)
              + named("source_address_type", "The es_address_type_t.", SSHLoginEvent.addressTypeNames) + [
                eslogger("source_address", .string),
                eslogger("username", .string),
                enrichment("has_uid", .boolean, "Whether `uid` is known."),
                eslogger("uid", .nullable(.integer), "Unsigned."),
            ]),
            event(ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGOUT, "An OpenSSH logout: es_event_openssh_logout_t.",
                  named("source_address_type", "The es_address_type_t.",
                        ConstantNames(names: SSHLoginEvent.addressTypeNames.names, unknown: "Unknown")) + [
                eslogger("source_address", .string),
                eslogger("username", .string),
                eslogger("uid", .integer, "Unsigned."),
            ]),
        ]
    }
    
    /// Authorization, MDM, TCC and Gatekeeper events.
    private static var securityEvents: [SchemaEvent] {
        let result = SchemaObject("A right's result: es_authorization_result_t.", [
            enrichment("id", .pattern(.uuid), "Mac Monitor's identifier for the result."),
            eslogger("right_name", .string),
        ] + named("rule_class", "The es_authorization_rule_class_t.",
                  ESAuthorizationResult.ruleClassNames) + [eslogger("granted", .boolean)])
        let profile = SchemaObject("A configuration profile: es_profile_t.", [
            eslogger("identifier", .string), eslogger("uuid", .string), eslogger("organization", .string),
            eslogger("display_name", .string), eslogger("scope", .string),
        ] + named("install_source", "The es_profile_source_t.", Profile.installSourceNames))
        return [
            event(ES_EVENT_TYPE_NOTIFY_AUTHORIZATION_PETITION,
                  "A process asked for authorization rights: es_event_authorization_petition_t.", [
                eslogger("instigator", .nullable(.ref("process"))),
                eslogger("petitioner", .nullable(.ref("process"))),
                enrichment("flags_array", .array(.values(AuthorizationPetitionEvent.flagNames(UInt32.max))),
                           "The names of the flags `flags` has."),
                eslogger("flags", .integer),
                eslogger("right_count", .integer),
                eslogger("rights", .array(.string)),
            ] + tokens("instigator", "petitioner")),
            event(ES_EVENT_TYPE_NOTIFY_AUTHORIZATION_JUDGEMENT,
                  "Authorization rights judged: es_event_authorization_judgement_t.", [
                eslogger("return_code", .integer),
                eslogger("result_count", .integer),
                eslogger("results", .array(.object(result))),
                eslogger("instigator", .nullable(.ref("process"))),
                eslogger("petitioner", .nullable(.ref("process"))),
            ] + tokens("instigator", "petitioner")),
            event(ES_EVENT_TYPE_NOTIFY_PROFILE_ADD, "A configuration profile installed: es_event_profile_add_t.", [
                eslogger("is_update", .boolean),
                eslogger("instigator", .nullable(.ref("process"))),
                eslogger("profile", .object(profile)),
            ] + tokens("instigator")),
            event(ES_EVENT_TYPE_NOTIFY_TCC_MODIFY, "A TCC permission changed: es_event_tcc_modify_t.", [
                eslogger("service", .string),
                eslogger("identity", .string),
            ] + named("identity_type", "The es_tcc_identity_type_t.", TCCModifyEvent.identityTypeNames)
              + named("update_type", "The es_tcc_event_type_t.", TCCModifyEvent.updateTypeNames) + [
                eslogger("instigator_token", .ref("audit_token")),
                eslogger("instigator", .nullable(.ref("process"))),
                eslogger("responsible_token", .nullable(.ref("audit_token"))),
                eslogger("responsible", .nullable(.ref("process"))),
            ] + named("right", "The es_tcc_authorization_right_t.", TCCModifyEvent.rightNames)
              + named("reason", "The es_tcc_authorization_reason_t.", TCCModifyEvent.reasonNames)),
            gatekeeperOverride,
        ]
    }
    
    /// Audit tokens added in message version 8, which Mac Monitor writes as `null` before it.
    ///
    /// - Parameter processes: The processes whose `<process>_token` keys these are.
    /// - Returns: The keys.
    private static func tokens(_ processes: String...) -> [SchemaKey] {
        processes.map { eslogger("\($0)_token", .nullable(.ref("audit_token")), "null before message version 8.") }
    }
    
    /// A background task event: who added or removed it, the app, and the item.
    ///
    /// - Parameters:
    ///   - type: The event's type.
    ///   - description: What the event is.
    ///   - keys: The event's own keys.
    /// - Returns: The event.
    private static func launchItem(_ type: es_event_type_t, _ description: String, _ keys: [SchemaKey]) -> SchemaEvent {
        event(type, description, [
            eslogger("instigator", .nullable(.ref("process"))),
            eslogger("app", .nullable(.ref("process"))),
            eslogger("item", .ref("launch_item")),
        ] + keys + [
            eslogger("instigator_token", .nullable(.ref("audit_token"))),
            eslogger("app_token", .nullable(.ref("audit_token"))),
        ])
    }
    
    /// An authentication: `es_event_authentication_t`, whose `data` holds the arm its `type` names.
    private static var authentication: SchemaEvent {
        let instigator = eslogger("instigator", .nullable(.ref("process")),
                                  "The process that asked for the authentication: the XPC caller.")
        let od = SchemaObject("Open Directory checked a record's password: es_event_authentication_od_t.", [
            instigator,
            eslogger("record_type", .string, "The record's type: typically Users."),
            eslogger("record_name", .string, "The record's name: for Users, the user name."),
            eslogger("node_name", .string, "Such as /Local/Default."),
            eslogger("db_path", .nullable(.string), "The database of a /Local/Default node."),
        ] + tokens("instigator"))
        let touchID = SchemaObject("Touch ID verified or identified a user: es_event_authentication_touchid_t.",
                                   [instigator] + named("touchid_mode", "The es_touchid_mode_t.",
                                                        AuthenticationEvent.touchIDModeNames) + [
            eslogger("uid", .nullable(.integer),
                     "The user authenticated, for a verification that succeeded. Unsigned."),
            enrichment("uid_human", .nullable(.string),
                       "The name of `uid`: null without one, or for a user this Mac doesn't know."),
        ] + tokens("instigator"))
        let token = SchemaObject("CryptoTokenKit authenticated with a token: es_event_authentication_token_t.", [
            instigator,
            eslogger("pubkey_hash", .string, "The hash of the public key."),
            eslogger("token_id", .string),
            eslogger("kerberos_principal", .nullable(.string), "Given when the token got a ticket-granting ticket."),
        ] + tokens("instigator"))
        let autoUnlock = SchemaObject("An Apple Watch unlocked the Mac or approved an authorization prompt: "
                                        + "es_event_authentication_auto_unlock_t.",
                                      [eslogger("username", .string)] + named("type", "The es_auto_unlock_type_t.",
                                                                              AuthenticationEvent.autoUnlockTypeNames))
        let other = Absence("`type` names another kind of authentication")
        return event(ES_EVENT_TYPE_NOTIFY_AUTHENTICATION, "An authentication was performed: es_event_authentication_t.",
                     [eslogger("success", .boolean)] + named("type", "The es_authentication_type_t.",
                                                             AuthenticationEvent.typeNames) + [
            eslogger("data", .object(SchemaObject("The arm `type` names. Empty for a type Mac Monitor doesn't know.", [
                eslogger("od", .object(od), absent: other),
                eslogger("touchid", .object(touchID), absent: other),
                eslogger("token", .object(token), absent: other),
                eslogger("auto_unlock", .object(autoUnlock), absent: other),
            ], keyCount: 0...1))),
        ])
    }
    
    /// A Gatekeeper override: `es_event_gatekeeper_user_override_t`.
    private static var gatekeeperOverride: SchemaEvent {
        event(ES_EVENT_TYPE_NOTIFY_GATEKEEPER_USER_OVERRIDE,
              "A user overrode Gatekeeper: es_event_gatekeeper_user_override_t.",
              named("file_type", "The es_gatekeeper_user_override_file_type_t.",
                    GatekeeperUserOverrideEvent.fileTypeNames) + [
            eslogger("file", .either([.string, .ref("file"), .null]),
                     "The file's path, or the file, as `file_type` says; null when the path is NULL.",
                     absent: Absence("`file_type` names neither")),
            enrichment("file_path", .string, "The file's path, when `file_type` names a path.",
                     absent: Absence("`file_type` doesn't name a path")),
            eslogger("sha256", .nullable(.pattern(.sha256)),
                     "The file's SHA-256 in uppercase hex, given for a file under 100 MB. Mac Monitor writes NULL when "
                        + "there's none, where eslogger writes null."),
            eslogger("signing_info", .nullable(.ref("signed_file_info"))),
        ])
    }
}
