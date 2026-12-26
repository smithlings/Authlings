// After a compromise of the krbtgt key, a reset has to retire it. The KDC
// keeps the previous krbtgt key so that tickets already issued still work,
// so one reset leaves the stolen key accepted. Microsoft, AD Forest
// Recovery, resetting the krbtgt password: "You should perform this
// operation twice", because "The password history value for the krbtgt
// account is 2". In the model, rotateKrbtgt is one password change:
//
//	rotateKrbtgt(kdc);   // new key in front, the previous one still accepted
//
// TODO:
//  1. Make respondToKrbtgtCompromise leave no key that the attacker held
//     in the accepted list. (Real domains wait out the maximum ticket
//     lifetime between the two resets.)
import { type Kdc, rotateKrbtgt } from "../kerberos_model/kerberos.ts";

export function respondToKrbtgtCompromise(kdc: Kdc): void {
	rotateKrbtgt(kdc);
	rotateKrbtgt(kdc);
}
