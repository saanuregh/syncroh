// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import java.util.concurrent.TimeUnit;

/** Starts the app again where the phone's maker ended it. */
public final class Watchdog extends JobService {
    private static final int ID = 1;

    static void schedule() {
        JobScheduler jobs = App.context.getSystemService(JobScheduler.class);
        if (jobs.getPendingJob(ID) != null) return;
        jobs.schedule(new JobInfo.Builder(ID, new ComponentName(App.context, Watchdog.class))
                .setPeriodic(TimeUnit.HOURS.toMillis(6))
                .setPersisted(true)
                .build());
    }

    @Override
    public boolean onStartJob(JobParameters parameters) {
        App.wake(this);
        return false;
    }

    @Override
    public boolean onStopJob(JobParameters parameters) {
        return false;
    }
}
