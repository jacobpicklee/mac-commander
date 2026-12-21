// thermal_darwin.m: interim thermal source until the helper's system.thermal_state exists
// (observe.md §1.2). NSProcessInfo.thermalState is 0 nominal, 1 fair, 2 serious, 3 critical.
#import <Foundation/Foundation.h>

#include "shim_darwin.h"

int mc_thermal_state(void) {
	int v = -1;
	@autoreleasepool {
		NSProcessInfo *pi = [NSProcessInfo processInfo];
		if (pi != nil) {
			v = (int)[pi thermalState];
		}
	}
	return v;
}
