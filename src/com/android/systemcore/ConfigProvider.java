package com.android.systemcore;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.util.Log;

public class ConfigProvider extends ContentProvider {
    private static final String TAG = "CoreSvc.Provider";

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Bundle call(String method, String arg, Bundle extras) {
        if (extras == null || getContext() == null) {
            return null;
        }
        if ("report_status".equals(method)) {
            String key = extras.getString("key");
            String value = extras.getString("value");
            if (key != null && value != null) {
                Log.d(TAG, "Received status update: " + key + "=" + value);
                try {
                    ConfigManager cfg = new ConfigManager(getContext());
                    cfg.set(key, value);
                } catch (Throwable t) {
                    Log.e(TAG, "Error updating config from provider: " + t.getMessage());
                }
            }
            return new Bundle();
        }
        if ("report_event".equals(method)) {
            String event = extras.getString("event");
            if (event != null && !event.isEmpty()) {
                try {
                    ConfigManager cfg = new ConfigManager(getContext());
                    cfg.appendEvent(event);
                } catch (Throwable t) {
                    Log.e(TAG, "Error appending event: " + t.getMessage());
                }
            }
            return new Bundle();
        }
        if ("report_hit".equals(method)) {
            String hitKey = extras.getString("hit_key");
            String detail = extras.getString("detail");
            try {
                ConfigManager cfg = new ConfigManager(getContext());
                if (hitKey != null) cfg.incrementHit(hitKey);
                if (detail != null && !detail.isEmpty()) cfg.appendEvent(detail);
            } catch (Throwable t) {
                Log.e(TAG, "Error recording hit: " + t.getMessage());
            }
            return new Bundle();
        }
        return null;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        return null;
    }

    @Override
    public String getType(Uri uri) {
        return null;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        return 0;
    }
}
