package application

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/manovaspace/orbit-auth/internal/domain"
)

// Deps are the application service's ports and runtime configuration. Every
// dependency is injected; the application layer reads no environment variable
// and imports no infrastructure package.
type Deps struct {
	OTP     domain.OTPStore
	Users   domain.UserStore
	Refresh domain.RefreshTokenStore
	Tokens  domain.APITokenStore
	Orgs    domain.OrgStore
	Invites domain.InviteStore
	// StaffUsers is the staff view of accounts and the audit trail.
	StaffUsers domain.StaffUserStore
	Signup     domain.SignupStore
	Notifier   domain.Notifier
	Flags      domain.Flags
	Clock      domain.Clock
	IDs        domain.IDGenerator
	Signer     domain.TokenSigner
	Hasher     domain.Hasher
	Codes      domain.CodeGenerator
	Secrets    domain.SecretGenerator

	// DevSMSCode is AUTH_DEV_SMS_CODE, a fixed six-digit code. When set, every
	// SMS challenge stores the hash of this code, and no SMS is sent. It is
	// accepted only in dev; cmd refuses it elsewhere.
	DevSMSCode string

	// SignupOpen is AUTH_SIGNUP=open. The default is false, so deployments
	// that do not opt in keep self-serve registration disabled.
	SignupOpen bool

	// InviteSignupDisabled is AUTH_INVITE_SIGNUP=off or false. Invite sign-up
	// is on by default and does not depend on SignupOpen: it needs a token that
	// an owner or admin issued, not self-serve registration. The field is the
	// disabled flag so the zero value keeps invite sign-up on.
	InviteSignupDisabled bool

	// InviteAcceptHosts is AUTH_INVITE_ACCEPT_HOSTS: the hosts an invitation's
	// accept_url may point at, each matching itself and its subdomains. Empty
	// refuses every accept_url.
	InviteAcceptHosts []string

	// DemoMode enables seeding on start; DemoUsers is the parsed
	// AUTH_DEMO_USERS array. Both are resolved by cmd from the environment.
	DemoMode  bool
	DemoUsers []domain.DemoUser

	// DefaultCallingCode is AUTH_DEFAULT_CALLING_CODE: the country calling code,
	// digits only and without "+", that completes a local mobile number such as
	// 09121234567. Empty means local numbers are not accepted at sign-in.
	DefaultCallingCode string

	// AutoSelectSingleOrg is AUTH_AUTO_SELECT_SINGLE_ORG. When true, a login
	// for a user with exactly one active membership carries that organization.
	AutoSelectSingleOrg bool

	// Google is the Google sign-in wiring. Nil means Google sign-in is off.
	Google *GoogleSignIn

	// Account is the store of the account owner's sign-in methods: Google links,
	// the password and the sessions. It is needed whether or not Google is on.
	Account domain.SignInMethodStore

	TOTP         domain.TOTPStore
	TOTPCipher   domain.TOTPCipher
	TOTPGen      domain.TOTPGenerator
	StepUpSigner domain.StepUpSigner
	TOTPIssuer   string

	OAuth        domain.OAuthServerStore
	OAuthClients domain.OAuthClientResolver

	Logger func(msg string, args ...any)
}

// Service orchestrates OTP, password, refresh-token and API-token flows.
type Service struct {
	otp                 domain.OTPStore
	users               domain.UserStore
	refresh             domain.RefreshTokenStore
	tokens              domain.APITokenStore
	orgs                domain.OrgStore
	invites             domain.InviteStore
	signup              domain.SignupStore
	notifier            domain.Notifier
	flags               domain.Flags
	clock               domain.Clock
	ids                 domain.IDGenerator
	signer              domain.TokenSigner
	hasher              domain.Hasher
	codes               domain.CodeGenerator
	secrets             domain.SecretGenerator
	devSMSCode          string
	signupOpen          bool
	inviteSignupOff     bool
	inviteAcceptHosts   []string
	demoMode            bool
	demoUsers           []domain.DemoUser
	autoSelectSingleOrg bool
	defaultCallingCode  string
	google              *GoogleSignIn
	account             domain.SignInMethodStore
	oauth               domain.OAuthServerStore
	oauthClients        domain.OAuthClientResolver
	logger              func(msg string, args ...any)
	// dummyHash is compared for password logins with no usable hash.
	dummyHash    string
	staffUsers   domain.StaffUserStore
	totp         domain.TOTPStore
	totpCipher   domain.TOTPCipher
	totpGen      domain.TOTPGenerator
	stepUpSigner domain.StepUpSigner
	totpIssuer   string
}

// NewService builds the service from its ports.
func NewService(deps Deps) *Service {
	logger := deps.Logger
	if logger == nil {
		logger = func(string, ...any) {}
	}
	totpIssuer := strings.TrimSpace(deps.TOTPIssuer)
	if totpIssuer == "" {
		totpIssuer = "Manova"
	}
	return &Service{
		otp:                 deps.OTP,
		users:               deps.Users,
		refresh:             deps.Refresh,
		tokens:              deps.Tokens,
		orgs:                deps.Orgs,
		invites:             deps.Invites,
		signup:              deps.Signup,
		notifier:            deps.Notifier,
		flags:               deps.Flags,
		clock:               deps.Clock,
		ids:                 deps.IDs,
		signer:              deps.Signer,
		hasher:              deps.Hasher,
		codes:               deps.Codes,
		secrets:             deps.Secrets,
		devSMSCode:          deps.DevSMSCode,
		signupOpen:          deps.SignupOpen,
		inviteSignupOff:     deps.InviteSignupDisabled,
		inviteAcceptHosts:   deps.InviteAcceptHosts,
		demoMode:            deps.DemoMode,
		demoUsers:           deps.DemoUsers,
		autoSelectSingleOrg: deps.AutoSelectSingleOrg,
		defaultCallingCode:  deps.DefaultCallingCode,
		google:              deps.Google,
		account:             deps.Account,
		oauth:               deps.OAuth,
		oauthClients:        deps.OAuthClients,
		dummyHash:           dummyPasswordHash(deps.Hasher),
		staffUsers:          deps.StaffUsers,
		totp:                deps.TOTP,
		totpCipher:          deps.TOTPCipher,
		totpGen:             deps.TOTPGen,
		stepUpSigner:        deps.StepUpSigner,
		totpIssuer:          totpIssuer,
		logger:              logger,
	}
}

func (s *Service) flag(ctx context.Context, name string) bool {
	if s.flags == nil {
		return false
	}
	return s.flags.Bool(ctx, name, false)
}

// otpResendCooldown is how long a number must wait before a new challenge is
// issued, when no guess has been made against the current one.
const otpResendCooldown = 60 * time.Second

// otpResendBlocked reports whether a new challenge for (identifier, channel,
// purpose) must wait. The cooldown is per purpose: a sign-in request never
// blocks or breaks a pending invitation code, and the other way round. The
// newest challenge blocks while it is unexpired and either was created less
// than otpResendCooldown ago or has a failed attempt. After guessing started,
// the code in flight stays the only one until it expires. A store failure does
// not block (it is logged); no challenge does not block.
func (s *Service) otpResendBlocked(ctx context.Context, identifier, channel string, purpose domain.OTPPurpose, now time.Time) bool {
	ch, err := s.otp.GetLatestChallenge(ctx, identifier, channel, purpose)
	if err != nil {
		if !errors.Is(err, domain.ErrChallengeNotFound) {
			s.logger("otp_resend_check_failed", "channel", channel, "identifier_hash", domain.HashIdentifier(identifier), "error", err)
		}
		return false
	}
	if !now.Before(ch.ExpiresAt) {
		return false
	}
	return ch.Attempts > 0 || now.Sub(ch.CreatedAt) < otpResendCooldown
}

// RequestOTP creates a one-time challenge and asks orbit-notifications to
// deliver it. A resend inside the cooldown, or while the current code is being
// guessed, is ErrOTPCooldown and nothing is sent.
func (s *Service) RequestOTP(ctx context.Context, identifier, channel, correlationID string) (time.Time, error) {
	identifier = strings.TrimSpace(identifier)
	channel = strings.TrimSpace(channel)
	if identifier == "" || channel == "" {
		return time.Time{}, fmt.Errorf("identifier and channel required")
	}
	switch channel {
	case domain.ChannelEmail:
		if !s.flag(ctx, "manova.auth.email_otp") {
			return time.Time{}, ErrEmailOTPDisabled
		}
	case domain.ChannelSMS:
		if !domain.IsE164(identifier) {
			return time.Time{}, fmt.Errorf("mobile must be E.164")
		}
		if !s.flag(ctx, "manova.auth.mobile_otp") {
			return time.Time{}, ErrMobileOTPDisabled
		}
	default:
		return time.Time{}, fmt.Errorf("unsupported channel %q", channel)
	}
	if s.otpResendBlocked(ctx, identifier, channel, domain.OTPPurposeSignIn, s.clock.Now()) {
		return time.Time{}, ErrOTPCooldown
	}

	ch, code, err := s.newOTPChallenge(ctx, identifier, channel, domain.OTPPurposeSignIn)
	if err != nil {
		return time.Time{}, err
	}
	if !s.usesDevSMSCode(channel) {
		if err := s.notifier.SendOTP(ctx, channel, identifier, code, correlationID); err != nil {
			return time.Time{}, err
		}
	}
	s.logger("otp_requested", "channel", channel, "identifier_hash", domain.HashIdentifier(identifier), "correlation_id", correlationID)
	return ch.ExpiresAt, nil
}

// newOTPChallenge creates and stores one challenge for purpose. RequestOTP,
// the invitation phone code and sign-up registration share it so all use the
// pinned TTL, code format and attempt limits.
func (s *Service) newOTPChallenge(ctx context.Context, identifier, channel string, purpose domain.OTPPurpose) (domain.OTPChallenge, string, error) {
	_ = s.otp.DeleteExpiredChallenges(ctx)
	ch, code, err := s.buildOTPChallenge(identifier, channel, purpose)
	if err != nil {
		return domain.OTPChallenge{}, "", err
	}
	if err := s.otp.UpsertChallenge(ctx, ch); err != nil {
		return domain.OTPChallenge{}, "", err
	}
	return ch, code, nil
}

// usesDevSMSCode reports whether challenges on channel carry the fixed dev code
// (AUTH_DEV_SMS_CODE) instead of a random one, and so send nothing.
func (s *Service) usesDevSMSCode(channel string) bool {
	return channel == domain.ChannelSMS && s.devSMSCode != ""
}

// buildOTPChallenge creates the challenge and code for purpose without writing
// them. The sign-up retry path writes the challenge through the signup store so
// the credential update and challenge rotation share one transaction.
func (s *Service) buildOTPChallenge(identifier, channel string, purpose domain.OTPPurpose) (domain.OTPChallenge, string, error) {
	code, err := s.challengeCode(channel)
	if err != nil {
		return domain.OTPChallenge{}, "", err
	}
	hash, err := s.hasher.Hash(code)
	if err != nil {
		return domain.OTPChallenge{}, "", err
	}
	now := s.clock.Now()
	return domain.OTPChallenge{
		ID:         s.ids.NewID(),
		Identifier: identifier,
		Channel:    channel,
		Purpose:    purpose,
		CodeHash:   hash,
		ExpiresAt:  now.Add(domain.OTPTTL),
		CreatedAt:  now,
	}, code, nil
}

// challengeCode returns the code for a new challenge on channel: the fixed dev
// code for SMS when one is configured, otherwise a random code.
func (s *Service) challengeCode(channel string) (string, error) {
	if s.usesDevSMSCode(channel) {
		return s.devSMSCode, nil
	}
	return s.codes.NewCode()
}

// consumeOTPChallenge deletes a challenge whose code was proven. A challenge
// that another request already consumed is the generic invalid-code error.
func (s *Service) consumeOTPChallenge(ctx context.Context, id string) error {
	err := s.otp.ConsumeChallenge(ctx, id)
	if errors.Is(err, domain.ErrChallengeConsumed) {
		return ErrInvalidOTPCode
	}
	return err
}

// VerifyOTP consumes a valid challenge and issues a token pair.
func (s *Service) VerifyOTP(ctx context.Context, identifier, channel, code string) (access, refresh string, expires time.Time, err error) {
	identifier = strings.TrimSpace(identifier)
	channel = strings.TrimSpace(channel)
	if identifier == "" || channel == "" || code == "" {
		return "", "", time.Time{}, ErrInvalidOTPCode
	}
	ch, err := s.otp.GetLatestChallenge(ctx, identifier, channel, domain.OTPPurposeSignIn)
	if err != nil {
		return "", "", time.Time{}, ErrInvalidOTPCode
	}
	if s.clock.Now().After(ch.ExpiresAt) {
		return "", "", time.Time{}, ErrInvalidOTPCode
	}
	// The attempt is counted before the slow compare, so concurrent guesses
	// cannot all see the same remaining budget.
	ok, err := s.otp.ConsumeAttempt(ctx, ch.ID)
	if err != nil {
		return "", "", time.Time{}, err
	}
	if !ok {
		return "", "", time.Time{}, ErrTooManyOTPAttempts
	}
	if !s.hasher.Compare(ch.CodeHash, code) {
		return "", "", time.Time{}, ErrInvalidOTPCode
	}
	if err := s.consumeOTPChallenge(ctx, ch.ID); err != nil {
		return "", "", time.Time{}, err
	}
	var user domain.User
	switch channel {
	case domain.ChannelEmail:
		user, err = s.users.FindOrCreateByEmail(ctx, identifier)
	case domain.ChannelSMS:
		user, err = s.users.FindOrCreateByMobile(ctx, identifier)
	default:
		return "", "", time.Time{}, fmt.Errorf("unsupported channel")
	}
	if err != nil {
		return "", "", time.Time{}, err
	}
	// A self-serve account stays unusable until VerifySignup activates it, and
	// a disabled account stays unusable until staff enable it. OTP login must
	// not be a shortcut around either.
	if user.Status != domain.UserActive {
		return "", "", time.Time{}, ErrInvalidOTPCode
	}
	if channel == domain.ChannelSMS {
		// The successful code is the proof that the number belongs to the
		// person. Sign-in does not depend on this record.
		if err := s.users.MarkMobileVerified(ctx, user.ID, s.clock.Now()); err != nil {
			return "", "", time.Time{}, err
		}
	}
	access, refresh, expires, err = s.issueTokens(ctx, user.ID)
	return access, refresh, expires, generic(err, ErrInvalidOTPCode)
}

// Refresh rotates a valid refresh token. The new pair keeps the remembered
// organization while the user is still an active member; if the membership was
// suspended or removed, the pair is issued without an org claim instead of
// failing the refresh. A token whose remembered organization staff have
// suspended is refused with ErrOrgSuspended before it is consumed, so it can be
// used again after reactivation.
func (s *Service) Refresh(ctx context.Context, refreshToken string) (access, refresh string, expires time.Time, err error) {
	hash := domain.HashRefreshToken(refreshToken)
	if _, rememberedOrg, findErr := s.refresh.FindValid(ctx, hash); findErr == nil && rememberedOrg != "" && s.orgs != nil {
		if org, getErr := s.orgs.GetOrg(ctx, rememberedOrg); getErr == nil && org.Status == domain.OrgStatusSuspended {
			return "", "", time.Time{}, domain.ErrOrgSuspended
		}
	}
	grant, err := s.refresh.Consume(ctx, hash, true)
	if err != nil {
		s.detectRefreshReuse(ctx, hash)
		return "", "", time.Time{}, ErrInvalidRefresh
	}
	if s.requireActiveUser(ctx, grant.UserID) != nil {
		return "", "", time.Time{}, ErrInvalidRefresh
	}
	access, refresh, expires, err = s.issueTokensForOrg(ctx, grant.UserID, s.activeOrg(ctx, grant.UserID, grant.OrgID), grant.FamilyID)
	return access, refresh, expires, generic(err, ErrInvalidRefresh)
}

// SelectOrg rotates the presented refresh token and issues a new pair carrying
// orgID. The caller must still be an active member of orgID, and the refresh
// token must belong to the caller, so a caller can neither switch another
// user's session nor select an organization they cannot access.
func (s *Service) SelectOrg(ctx context.Context, userID, refreshToken, orgID string) (access, refresh string, expires time.Time, err error) {
	userID = strings.TrimSpace(userID)
	orgID = strings.TrimSpace(orgID)
	if userID == "" || orgID == "" {
		return "", "", time.Time{}, ErrInvalidRefresh
	}
	if s.requireActiveUser(ctx, userID) != nil {
		return "", "", time.Time{}, ErrInvalidRefresh
	}
	if s.orgs == nil {
		return "", "", time.Time{}, domain.ErrNotMember
	}
	active, err := s.IsActiveMember(ctx, orgID, userID)
	if err != nil {
		return "", "", time.Time{}, err
	}
	if !active {
		return "", "", time.Time{}, domain.ErrNotMember
	}
	org, err := s.orgs.GetOrg(ctx, orgID)
	if err != nil {
		return "", "", time.Time{}, err
	}
	if org.Status == domain.OrgStatusSuspended {
		return "", "", time.Time{}, domain.ErrOrgSuspended
	}
	hash := domain.HashRefreshToken(refreshToken)
	tokenUserID, _, err := s.refresh.FindValid(ctx, hash)
	if err != nil {
		// A rotated token is no longer valid, so this is where its reuse shows.
		s.detectRefreshReuse(ctx, hash)
		return "", "", time.Time{}, ErrInvalidRefresh
	}
	if tokenUserID != userID {
		return "", "", time.Time{}, ErrInvalidRefresh
	}
	// Consume, not Revoke: a concurrent redemption that wins the race must
	// make this one fail.
	grant, err := s.refresh.Consume(ctx, hash, true)
	if err != nil {
		s.detectRefreshReuse(ctx, hash)
		return "", "", time.Time{}, ErrInvalidRefresh
	}
	access, refresh, expires, err = s.issueTokensForOrg(ctx, userID, orgID, grant.FamilyID)
	return access, refresh, expires, generic(err, ErrInvalidRefresh)
}

// RevokeRefresh revokes the presented refresh token so it can no longer be
// redeemed. It is idempotent: an empty, unknown, revoked or expired token
// returns nil, so logout does not reveal whether the token was valid. Any
// other store error is returned.
func (s *Service) RevokeRefresh(ctx context.Context, refreshToken string) error {
	if strings.TrimSpace(refreshToken) == "" {
		return nil
	}
	_, err := s.refresh.Consume(ctx, domain.HashRefreshToken(refreshToken), false)
	if err != nil && !errors.Is(err, domain.ErrRefreshTokenNotFound) {
		return err
	}
	return nil
}

// detectRefreshReuse runs after a refresh token was refused. If the token was
// consumed by a rotation, it has been copied: the legitimate client rotated it
// and the copy is being used now. A reuse inside domain.RefreshReuseGrace is a
// race between two requests with the same token and only is logged. A later
// reuse revokes every live token of the family. The token and its hash are
// never logged. A lookup failure does nothing: the caller already refuses the
// request.
func (s *Service) detectRefreshReuse(ctx context.Context, hash string) {
	rotated, err := s.refresh.FindRotated(ctx, hash)
	if err != nil {
		return
	}
	if s.clock.Now().Sub(rotated.RotatedAt) <= domain.RefreshReuseGrace {
		s.logger("refresh_token_race", "user_id", rotated.UserID, "family_id", rotated.FamilyID)
		return
	}
	revoked, err := s.refresh.RevokeFamily(ctx, rotated.FamilyID)
	if err != nil {
		s.logger("refresh_token_family_revoke_failed", "user_id", rotated.UserID, "family_id", rotated.FamilyID, "error", err)
		return
	}
	s.logger("refresh_token_reuse_detected", "user_id", rotated.UserID, "family_id", rotated.FamilyID, "revoked", revoked)
}

// issueTokens issues a pair for a login, applying single-organization
// auto-select when enabled.
func (s *Service) issueTokens(ctx context.Context, userID string) (access, refresh string, expires time.Time, err error) {
	orgID := ""
	if s.autoSelectSingleOrg {
		orgID = s.singleActiveOrg(ctx, userID)
	}
	return s.issueTokensForOrg(ctx, userID, orgID, "")
}

// singleActiveOrg returns the only active organization of userID, or an empty
// string for zero or many memberships. A suspended organization is not selected
// at login, since a token carrying it could never be refreshed. A store failure
// is treated as no organization so an optional convenience claim never blocks
// login.
func (s *Service) singleActiveOrg(ctx context.Context, userID string) string {
	if s.orgs == nil {
		return ""
	}
	orgs, err := s.orgs.ListOrgsForUser(ctx, userID)
	if err != nil || len(orgs) != 1 || orgs[0].Status == domain.OrgStatusSuspended {
		return ""
	}
	return orgs[0].ID
}

// activeOrg keeps orgID only while the user still has an active membership.
func (s *Service) activeOrg(ctx context.Context, userID, orgID string) string {
	if orgID == "" || s.orgs == nil {
		return ""
	}
	active, err := s.IsActiveMember(ctx, orgID, userID)
	if err != nil || !active {
		return ""
	}
	return orgID
}

// issueTokensForOrg issues a pair for userID. An empty familyID starts a new
// refresh-token family (a sign-in); a rotation passes the family of the token it
// consumed.
func (s *Service) issueTokensForOrg(ctx context.Context, userID, orgID, familyID string) (access, refresh string, expires time.Time, err error) {
	now := s.clock.Now()
	expires = now.Add(domain.AccessTokenTTL)
	if orgID == "" {
		access, err = s.signer.SignAccessToken(userID, expires)
	} else {
		access, err = s.signer.SignAccessTokenWithOrg(userID, orgID, expires)
	}
	if err != nil {
		return "", "", time.Time{}, err
	}
	refresh = s.ids.NewID() + s.ids.NewID()
	if err := s.refresh.Store(ctx, userID, orgID, familyID, domain.HashRefreshToken(refresh), now.Add(domain.RefreshTokenTTL)); err != nil {
		return "", "", time.Time{}, err
	}
	return access, refresh, expires, nil
}
