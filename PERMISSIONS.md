# OpenPhone permissions audit

The upstream engine (Bcore) declares 249 unique permissions, because guest
apps inherit the host app's permission set. OpenPhone removes 154 of them
in `app/src/main/AndroidManifest.xml` via `tools:node="remove"`, leaving 95.

## Removed (154)
Vendor/launcher/badge permissions (Samsung/Huawei/Oppo/etc.), SMS/MMS, call log,
contacts, calendar, body sensors, background location, all-files access
(MANAGE_EXTERNAL_STORAGE), usage stats, log reading, accounts/profile/social,
voicemail, browser history, outgoing-call and phone-number access, activity
recognition, media-location, clipboard and dictionary access.

Guest apps that need those features will simply not get them inside OpenPhone.
That is intentional for the MVP; re-adding any permission needs a documented reason.

<details><summary>Full removed list</summary>

- `android.permission.ACCESS_BACKGROUND_LOCATION`
- `android.permission.ACCESS_MEDIA_LOCATION`
- `android.permission.ACCOUNT_MANAGER`
- `android.permission.ACTIVITY_RECOGNITION`
- `android.permission.AUTHENTICATE_ACCOUNTS`
- `android.permission.BODY_SENSORS`
- `android.permission.BODY_SENSORS_BACKGROUND`
- `android.permission.BROADCAST_SMS`
- `android.permission.BROADCAST_WAP_PUSH`
- `android.permission.CALL_PHONE`
- `android.permission.GET_ACCOUNTS`
- `android.permission.GET_CLIPS`
- `android.permission.MANAGE_ACCOUNTS`
- `android.permission.MANAGE_EXTERNAL_STORAGE`
- `android.permission.PACKAGE_USAGE_STATS`
- `android.permission.PROCESS_OUTGOING_CALLS`
- `android.permission.READ_CALENDAR`
- `android.permission.READ_CALL_LOG`
- `android.permission.READ_CELL_BROADCASTS`
- `android.permission.READ_CLIPS`
- `android.permission.READ_CONTACTS`
- `android.permission.READ_LOGS`
- `android.permission.READ_OWNER_DATA`
- `android.permission.READ_PHONE_NUMBERS`
- `android.permission.READ_PRECISE_PHONE_STATE`
- `android.permission.READ_PROFILE`
- `android.permission.READ_SMS`
- `android.permission.READ_SOCIAL_STREAM`
- `android.permission.READ_USER_DICTIONARY`
- `android.permission.RECEIVE_MMS`
- `android.permission.RECEIVE_SMS`
- `android.permission.SEND_SMS`
- `android.permission.SUBSCRIBED_FEEDS_READ`
- `android.permission.SUBSCRIBED_FEEDS_WRITE`
- `android.permission.USE_CREDENTIALS`
- `android.permission.WRITE_CALENDAR`
- `android.permission.WRITE_CALL_LOG`
- `android.permission.WRITE_CLIPS`
- `android.permission.WRITE_CONTACTS`
- `android.permission.WRITE_OWNER_DATA`
- `android.permission.WRITE_PROFILE`
- `android.permission.WRITE_SMS`
- `android.permission.WRITE_SOCIAL_STREAM`
- `android.permission.WRITE_USER_DICTIONARY`
- `android.provider.Telephony.SMS_RECEIVED`
- `cn.nubia.launcher.permission.READ_SETTINGS`
- `com.actionlauncher.playstore.permission.READ_SETTINGS`
- `com.anddoes.launcher.permission.READ_SETTINGS`
- `com.anddoes.launcher.permission.UPDATE_COUNT`
- `com.android.alarm.permission.SET_ALARM`
- `com.android.browser.permission.READ_HISTORY_BOOKMARKS`
- `com.android.browser.permission.WRITE_HISTORY_BOOKMARKS`
- `com.android.launcher.permission.INSTALL_SHORTCUT`
- `com.android.launcher.permission.READ_SETTINGS`
- `com.android.launcher.permission.UNINSTALL_SHORTCUT`
- `com.android.launcher.permission.WRITE_SETTINGS`
- `com.android.launcher2.permission.READ_SETTINGS`
- `com.android.launcher3.permission.READ_SETTINGS`
- `com.android.vending.BILLING`
- `com.android.vending.CHECK_LICENSE`
- `com.android.voicemail.permission.ADD_VOICEMAIL`
- `com.android.voicemail.permission.READ_WRITE_ALL_VOICEMAIL`
- `com.apusapps.launcher.permission.READ_SETTINGS`
- `com.bbk.launcher2.permission.READ_SETTINGS`
- `com.google.android.c2dm.permission.RECEIVE`
- `com.google.android.gms.permission.ACCESS_BACKGROUND_LOCATION`
- `com.google.android.gms.permission.ACCESS_COARSE_LOCATION`
- `com.google.android.gms.permission.ACCESS_FINE_LOCATION`
- `com.google.android.gms.permission.ACCESS_MEDIA_LOCATION`
- `com.google.android.gms.permission.ACCESS_NETWORK_STATE`
- `com.google.android.gms.permission.ACCESS_WIFI_STATE`
- `com.google.android.gms.permission.ACTIVITY_RECOGNITION`
- `com.google.android.gms.permission.AD_ID_NOTIFICATION`
- `com.google.android.gms.permission.BLUETOOTH_ADVERTISE`
- `com.google.android.gms.permission.BLUETOOTH_CONNECT`
- `com.google.android.gms.permission.BLUETOOTH_SCAN`
- `com.google.android.gms.permission.BODY_SENSORS`
- `com.google.android.gms.permission.BODY_SENSORS_BACKGROUND`
- `com.google.android.gms.permission.CAMERA`
- `com.google.android.gms.permission.CHANGE_NETWORK_STATE`
- `com.google.android.gms.permission.CHANGE_WIFI_STATE`
- `com.google.android.gms.permission.FOREGROUND_SERVICE`
- `com.google.android.gms.permission.FOREGROUND_SERVICE_CAMERA`
- `com.google.android.gms.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE`
- `com.google.android.gms.permission.FOREGROUND_SERVICE_DATA_SYNC`
- `com.google.android.gms.permission.FOREGROUND_SERVICE_HEALTH`
- `com.google.android.gms.permission.FOREGROUND_SERVICE_LOCATION`
- `com.google.android.gms.permission.FOREGROUND_SERVICE_MEDIA_PLAYBACK`
- `com.google.android.gms.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION`
- `com.google.android.gms.permission.FOREGROUND_SERVICE_MICROPHONE`
- `com.google.android.gms.permission.FOREGROUND_SERVICE_PHONE_CALL`
- `com.google.android.gms.permission.FOREGROUND_SERVICE_SPECIAL_USE`
- `com.google.android.gms.permission.FOREGROUND_SERVICE_SYSTEM_EXEMPTED`
- `com.google.android.gms.permission.INTERNET`
- `com.google.android.gms.permission.MANAGE_EXTERNAL_STORAGE`
- `com.google.android.gms.permission.NEARBY_WIFI_DEVICES`
- `com.google.android.gms.permission.POST_NOTIFICATIONS`
- `com.google.android.gms.permission.READ_APP_SPECIFIC_EXTERNAL_STORAGE`
- `com.google.android.gms.permission.READ_CALENDAR`
- `com.google.android.gms.permission.READ_CALL_LOG`
- `com.google.android.gms.permission.READ_CONTACTS`
- `com.google.android.gms.permission.READ_DEVICE_CONFIG`
- `com.google.android.gms.permission.READ_EXTERNAL_STORAGE`
- `com.google.android.gms.permission.READ_MEDIA_AUDIO`
- `com.google.android.gms.permission.READ_MEDIA_IMAGES`
- `com.google.android.gms.permission.READ_MEDIA_VIDEO`
- `com.google.android.gms.permission.READ_PHONE_NUMBERS`
- `com.google.android.gms.permission.READ_PHONE_STATE`
- `com.google.android.gms.permission.READ_PRECISE_PHONE_STATE`
- `com.google.android.gms.permission.RECORD_AUDIO`
- `com.google.android.gms.permission.VIBRATE`
- `com.google.android.gms.permission.WAKE_LOCK`
- `com.google.android.gms.permission.WRITE_APP_SPECIFIC_EXTERNAL_STORAGE`
- `com.google.android.gms.permission.WRITE_CALENDAR`
- `com.google.android.gms.permission.WRITE_CALL_LOG`
- `com.google.android.gms.permission.WRITE_CONTACTS`
- `com.google.android.gms.permission.WRITE_EXTERNAL_STORAGE`
- `com.google.android.launcher.permission.READ_SETTINGS`
- `com.google.android.providers.gsf.permission.READ_GSERVICES`
- `com.google.android.providers.talk.permission.READ_ONLY`
- `com.google.android.providers.talk.permission.WRITE_ONLY`
- `com.htc.launcher.permission.READ_SETTINGS`
- `com.htc.launcher.permission.UPDATE_SHORTCUT`
- `com.huawei.android.launcher.permission.CHANGE_BADGE`
- `com.huawei.android.launcher.permission.READ_SETTINGS`
- `com.huawei.android.launcher.permission.WRITE_SETTINGS`
- `com.huawei.authentication.HW_ACCESS_AUTH_SERVICE`
- `com.lenovo.launcher.permission.READ_SETTINGS`
- `com.majeur.launcher.permission.UPDATE_BADGE`
- `com.mx.launcher.permission.READ_SETTINGS`
- `com.oppo.launcher.permission.READ_SETTINGS`
- `com.oppo.launcher.permission.WRITE_SETTINGS`
- `com.s.launcher.permission.READ_SETTINGS`
- `com.samsung.android.providers.context.permission.READ_RECORD_AUDIO`
- `com.samsung.android.providers.context.permission.WRITE_RECORD_AUDIO`
- `com.samsung.android.providers.context.permission.WRITE_USE_APP_FEATURE_SURVEY`
- `com.samsung.android.scloud.backup.lib.read`
- `com.samsung.android.scloud.backup.lib.write`
- `com.samsung.svoice.sync.ACCESS_SERVICE`
- `com.samsung.svoice.sync.READ_DATABASE`
- `com.samsung.svoice.sync.WRITE_DATABASE`
- `com.sec.android.app.voicenote.Controller`
- `com.sec.android.permission.LAUNCH_PERSONAL_PAGE_SERVICE`
- `com.sec.android.permission.VOIP_INTERFACE`
- `com.sec.android.provider.badge.permission.READ`
- `com.sec.android.provider.badge.permission.WRITE`
- `com.sec.android.settings.permission.SOFT_RESET`
- `com.sonyericsson.home.permission.BROADCAST_BADGE`
- `com.sonymobile.home.permission.PROVIDER_INSERT_BADGE`
- `com.teslacoilsw.launcher.permission.READ_SETTINGS`
- `com.tsf.shell.permission.READ_SETTINGS`
- `me.everything.badger.permission.BADGE_COUNT_READ`
- `me.everything.badger.permission.BADGE_COUNT_WRITE`
- `sec.android.permission.READ_MSG_PREF`

</details>

## Kept (95)
Core guest functionality: internet/network state, camera, microphone, foreground
location, media images/video/audio, notifications, Bluetooth/NFC, legacy storage,
QUERY_ALL_PACKAGES (to list apps to clone), install-packages request, foreground
service, wake lock, vibrate, overlay and similar runtime plumbing.

<details><summary>Full kept list</summary>

- `android.hardware.usb.host`
- `android.permission.ACCESS_CACHE_FILESYSTEM`
- `android.permission.ACCESS_COARSE_LOCATION`
- `android.permission.ACCESS_DOWNLOAD_MANAGER`
- `android.permission.ACCESS_FINE_LOCATION`
- `android.permission.ACCESS_GPS`
- `android.permission.ACCESS_LOCATION_EXTRA_COMMANDS`
- `android.permission.ACCESS_NETWORK_STATE`
- `android.permission.ACCESS_WIFI_STATE`
- `android.permission.ACCESS_WIMAX_STATE`
- `android.permission.BATTERY_STATS`
- `android.permission.BIND_APPWIDGET`
- `android.permission.BIND_DIRECTORY_SEARCH`
- `android.permission.BIND_VPN_SERVICE`
- `android.permission.BLUETOOTH`
- `android.permission.BLUETOOTH_ADMIN`
- `android.permission.BLUETOOTH_ADVERTISE`
- `android.permission.BLUETOOTH_CONNECT`
- `android.permission.BLUETOOTH_SCAN`
- `android.permission.BROADCAST_STICKY`
- `android.permission.CAMERA`
- `android.permission.CHANGE_CONFIGURATION`
- `android.permission.CHANGE_NETWORK_STATE`
- `android.permission.CHANGE_WIFI_MULTICAST_STATE`
- `android.permission.CHANGE_WIFI_STATE`
- `android.permission.CHANGE_WIMAX_STATE`
- `android.permission.CLEAR_APP_CACHE`
- `android.permission.CLEAR_APP_USER_DATA`
- `android.permission.DELETE_PACKAGES`
- `android.permission.DEVICE_POWER`
- `android.permission.DISABLE_KEYGUARD`
- `android.permission.DOWNLOAD_WITHOUT_NOTIFICATION`
- `android.permission.EXPAND_STATUS_BAR`
- `android.permission.FLASHLIGHT`
- `android.permission.FOREGROUND_SERVICE`
- `android.permission.FOREGROUND_SERVICE_MICROPHONE`
- `android.permission.FOREGROUND_SERVICE_SPECIAL_USE`
- `android.permission.GET_INTENT_SENDER_INTENT`
- `android.permission.GET_PACKAGE_SIZE`
- `android.permission.GET_TASKS`
- `android.permission.HARDWARE_TEST`
- `android.permission.INSTALL_PACKAGES`
- `android.permission.INTERACT_ACROSS_USERS`
- `android.permission.INTERACT_ACROSS_USERS_FULL`
- `android.permission.INTERNET`
- `android.permission.KILL_BACKGROUND_PROCESSES`
- `android.permission.MODIFY_AUDIO_SETTINGS`
- `android.permission.MOUNT_UNMOUNT_FILESYSTEMS`
- `android.permission.NEARBY_WIFI_DEVICES`
- `android.permission.NFC`
- `android.permission.PERSISTENT_ACTIVITY`
- `android.permission.POST_NOTIFICATIONS`
- `android.permission.QUERY_ADVANCED_PROTECTION_MODE`
- `android.permission.QUERY_ALL_PACKAGES`
- `android.permission.READ_APP_BADGE`
- `android.permission.READ_APP_SPECIFIC_EXTERNAL_STORAGE`
- `android.permission.READ_DEVICE_CONFIG`
- `android.permission.READ_EXTERNAL_STORAGE`
- `android.permission.READ_INSTALL_SESSIONS`
- `android.permission.READ_MEDIA_AUDIO`
- `android.permission.READ_MEDIA_AUDIO_USER_SELECTED`
- `android.permission.READ_MEDIA_AURAL`
- `android.permission.READ_MEDIA_AURAL_USER_SELECTED`
- `android.permission.READ_MEDIA_IMAGES`
- `android.permission.READ_MEDIA_IMAGES_USER_SELECTED`
- `android.permission.READ_MEDIA_VIDEO`
- `android.permission.READ_MEDIA_VIDEO_USER_SELECTED`
- `android.permission.READ_MEDIA_VISUAL`
- `android.permission.READ_MEDIA_VISUAL_USER_SELECTED`
- `android.permission.READ_PHONE_STATE`
- `android.permission.READ_SYNC_SETTINGS`
- `android.permission.READ_SYNC_STATS`
- `android.permission.RECEIVE_BOOT_COMPLETED`
- `android.permission.RECORD_AUDIO`
- `android.permission.REORDER_TASKS`
- `android.permission.REQUEST_INSTALL_PACKAGES`
- `android.permission.RESTART_PACKAGES`
- `android.permission.SEND_RESPOND_VIA_MESSAGE`
- `android.permission.SET_TIME`
- `android.permission.SET_TIME_ZONE`
- `android.permission.SET_WALLPAPER`
- `android.permission.SET_WALLPAPER_HINTS`
- `android.permission.SYSTEM_ALERT_WINDOW`
- `android.permission.SYSTEM_OVERLAY_WINDOW`
- `android.permission.TRANSMIT_IR`
- `android.permission.UPDATE_APP_OPS_STATS`
- `android.permission.USE_FINGERPRINT`
- `android.permission.USE_SIP`
- `android.permission.VIBRATE`
- `android.permission.WAKE_LOCK`
- `android.permission.WRITE_APP_SPECIFIC_EXTERNAL_STORAGE`
- `android.permission.WRITE_EXTERNAL_STORAGE`
- `android.permission.WRITE_MEDIA_STORAGE`
- `android.permission.WRITE_SETTINGS`
- `android.permission.WRITE_SYNC_SETTINGS`

</details>

## Other privacy changes
- `android:allowBackup="false"` so guest data is not backed up to cloud by default.
- Upstream "Send Logs" upload entry removed from Settings. OpenPhone has no
  telemetry, no ads, and no log upload.
- Guest root is per-instance, default OFF, behind a warning dialog
  (enforcement is a marked stub in the MVP).
