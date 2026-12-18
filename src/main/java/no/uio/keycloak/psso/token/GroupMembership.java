/* Copyright 2025 University of Oslo, Norway
 # This file is part of the Keycloak Platform SSO Extension codebase.
 #
 # This extension for Keycloak is free software; you can redistribute
 # it and/or modify it under the terms of the GNU General Public License
 # as published by the Free Software Foundation;
 # either version 2 of the License, or (at your option) any later version.
 #
 # This extension is distributed in the hope that it will be useful, but
 # WITHOUT ANY WARRANTY; without even the implied warranty of
 # MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 # General Public License for more details.
 #
 # You should have received a copy of the GNU General Public License
 # along with this extension; if not, write to the Free Software Foundation,
 # Inc., 59 Temple Place, Suite 330, Boston, MA 02111-1307, USA.
*/

package no.uio.keycloak.psso.token;

import org.keycloak.component.ComponentModel;
import org.keycloak.utils.JsonUtils;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Answers the group membership requests macOS sends with a Platform SSO login.
 */
public final class GroupMembership {

    /** The default for every group claim name, as in macOS. */
    public static final String GROUPS = "groups";

    private GroupMembership() {
    }

    /**
     * The claim names in use, from the Platform Single Sign-on settings. Blank or missing names are "groups".
     *
     * @param sourceClaim   ID token claim, filled by protocol mappers, listing the user's groups
     * @param requestClaim  login request claim with the groups, when the SSO extension sets
     *                      groupRequestClaimName
     * @param responseClaim ID token claim the granted groups are returned in (groupResponseClaimName)
     */
    public record Settings(String sourceClaim, String requestClaim, String responseClaim) {

        public static final Settings DEFAULT = new Settings(GROUPS, GROUPS, GROUPS);

        public static Settings from(ComponentModel config) {
            if (config == null) {
                return DEFAULT;
            }
            return new Settings(
                    orGroups(config.get("groupAttribute")),
                    orGroups(config.get("groupRequestClaimName")),
                    orGroups(config.get("groupResponseClaimName")));
        }

        private static String orGroups(String name) {
            return name == null || name.isBlank() ? GROUPS : name.trim();
        }
    }

    /**
     * Extracts the groups a login request asks about. macOS sends them in one of two shapes:
     * <ul>
     *   <li>without groupRequestClaimName, as an OIDC claims request:
     *       {"claims": {"id_token": {"groups": {"values": ["group1"]}}}}, keyed by the response claim name
     *       or "groups";</li>
     *   <li>with groupRequestClaimName set, as a top-level claim of that name: {"mac_groups": ["group1"]}.</li>
     * </ul>
     *
     * @return the requested group names, or an empty list if absent or not in an expected shape
     */
    public static List<String> requestedGroups(Map<String, Object> claims, Settings settings) {
        Stream<Object> requested = Stream.of(claims.get(settings.requestClaim()));
        if (claims.get("claims") instanceof Map<?, ?> requestedClaims
                && requestedClaims.get("id_token") instanceof Map<?, ?> idToken) {
            requested = Stream.concat(requested, Stream.of(settings.responseClaim(), GROUPS).distinct()
                    .map(name -> idToken.get(name) instanceof Map<?, ?> claim ? claim.get("values") : null));
        }
        return requested.flatMap(GroupMembership::names).distinct().toList();
    }

    /** A claim value as names: a list of strings, or a single string. */
    private static Stream<String> names(Object value) {
        Stream<?> values = value instanceof Collection<?> c ? c.stream()
                : value instanceof String single ? Stream.of(single) : Stream.empty();
        return values.filter(String.class::isInstance).map(String.class::cast);
    }

    /**
     * Filters the requested groups down to those listed in a claim of the ID token, spelled as requested.
     *
     * @param tokenClaims the ID token claims, as filled by the client's protocol mappers
     * @param groupClaim  name of the claim listing the user's groups, "groups" if blank. Dots denote
     *                    nesting, as in the "Token Claim Name" of a mapper.
     */
    static List<String> grantedGroups(Map<String, Object> tokenClaims, String groupClaim, List<String> requested) {
        String claim = groupClaim == null || groupClaim.isBlank() ? GROUPS : groupClaim.trim();
        Object value = tokenClaims;
        for (String key : JsonUtils.splitClaimPath(claim)) {
            value = value instanceof Map<?, ?> map ? map.get(key) : null;
        }

        // A mapper that is not multivalued yields a single string instead of a list, and group
        // mappers with "Full group path" on yield /staff where a Mac asks for staff.
        Set<String> memberOf = names(value)
                .map(GroupMembership::withoutLeadingSlash)
                .collect(Collectors.toSet());
        return requested.stream()
                .filter(name -> memberOf.contains(withoutLeadingSlash(name)))
                .distinct()
                .toList();
    }

    private static String withoutLeadingSlash(String path) {
        return path.startsWith("/") ? path.substring(1) : path;
    }
}
