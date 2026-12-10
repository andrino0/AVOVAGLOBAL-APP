package org.avovaglobal.app;

import android.app.Application;

import com.onesignal.Continue;
import com.onesignal.OneSignal;

public class ApplicationClass extends Application {
    private static final String ONESIGNAL_APP_ID = "7b32554b-caef-47ea-92b3-62a163a3bcaa";

    @Override
    public void onCreate() {
        super.onCreate();

        OneSignal.initWithContext(this, ONESIGNAL_APP_ID);
        OneSignal.getNotifications().requestPermission(false, Continue.none());
    }
}
