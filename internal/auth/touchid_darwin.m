#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <dispatch/dispatch.h>
#include <stdlib.h>
#include <string.h>

enum {
	SKILLGATE_AUTH_OK = 0,
	SKILLGATE_AUTH_UNAVAILABLE = 1,
	SKILLGATE_AUTH_DENIED = 2,
};

static void set_out_err(char **out_err, const char *msg) {
	if (out_err == NULL) {
		return;
	}
	if (msg == NULL || msg[0] == '\0') {
		*out_err = NULL;
		return;
	}
	*out_err = strdup(msg);
}

int skillgate_verify_touchid(const char *reason, char **out_err) {
	if (out_err != NULL) {
		*out_err = NULL;
	}
	if (reason == NULL || reason[0] == '\0') {
		set_out_err(out_err, "empty authentication reason");
		return SKILLGATE_AUTH_DENIED;
	}

	@autoreleasepool {
		NSString *nsReason = [NSString stringWithUTF8String:reason];
		if (nsReason == nil) {
			set_out_err(out_err, "invalid UTF-8 authentication reason");
			return SKILLGATE_AUTH_DENIED;
		}
		NSString *trimmed = [nsReason stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
		if ([trimmed length] == 0) {
			set_out_err(out_err, "empty authentication reason");
			return SKILLGATE_AUTH_DENIED;
		}

		LAContext *context = [[LAContext alloc] init];
		if (context == nil) {
			set_out_err(out_err, "failed to create LAContext");
			return SKILLGATE_AUTH_UNAVAILABLE;
		}

		NSError *canEvalErr = nil;
		if (![context canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&canEvalErr]) {
			const char *desc = canEvalErr != nil ? [[canEvalErr localizedDescription] UTF8String] : NULL;
			set_out_err(out_err, desc != NULL ? desc : "canEvaluatePolicy failed");
			[context invalidate];
			return SKILLGATE_AUTH_UNAVAILABLE;
		}

		dispatch_semaphore_t sem = dispatch_semaphore_create(0);
		if (sem == NULL) {
			set_out_err(out_err, "failed to create dispatch semaphore");
			[context invalidate];
			return SKILLGATE_AUTH_UNAVAILABLE;
		}

		__block BOOL evalSuccess = NO;
		__block NSString *evalErrDesc = nil;

		[context evaluatePolicy:LAPolicyDeviceOwnerAuthentication
		        localizedReason:nsReason
		                  reply:^(BOOL success, NSError * _Nullable error) {
			@autoreleasepool {
				evalSuccess = success;
				if (!success) {
					if (error != nil) {
						evalErrDesc = [[error localizedDescription] copy];
					} else {
						evalErrDesc = @"authentication failed";
					}
				}
				dispatch_semaphore_signal(sem);
			}
		}];

		dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
		[context invalidate];

		if (!evalSuccess) {
			const char *desc = evalErrDesc != nil ? [evalErrDesc UTF8String] : NULL;
			set_out_err(out_err, desc != NULL ? desc : "authentication denied");
			return SKILLGATE_AUTH_DENIED;
		}
		return SKILLGATE_AUTH_OK;
	}
}
