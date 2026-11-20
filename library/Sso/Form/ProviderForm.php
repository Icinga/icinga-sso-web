<?php

// SPDX-FileCopyrightText: 2026 Icinga GmbH <https://icinga.com>
// SPDX-License-Identifier: GPL-3.0-or-later

namespace Icinga\Module\Sso\Form;

use GuzzleHttp\Client;
use GuzzleHttp\Psr7\Exception\MalformedUriException;
use GuzzleHttp\Psr7\Uri;
use Icinga\Util\Json;
use Icinga\Web\Session;
use ipl\Html\FormElement\FieldsetElement;
use ipl\I18n\Translation;
use ipl\Validator\CallbackValidator;
use ipl\Validator\RegexMatchValidator;
use ipl\Validator\RegexSyntaxValidator;
use ipl\Web\Common\CsrfCounterMeasure;
use ipl\Web\Compat\CompatForm;
use ipl\Web\Url;
use Throwable;

class ProviderForm extends CompatForm
{
    use CsrfCounterMeasure;
    use Translation;

    /**
     * Create a new ProviderForm
     *
     * @param ?string $providerId ID of the provider to edit, or null for a new provider
     */
    public function __construct(protected readonly ?string $providerId = null)
    {
    }

    protected function assemble(): void
    {
        $this->addElement('text', 'name', [
            'label'       => $this->translate('Name'),
            'description' => $this->translate('Display Name'),
            'required'    => true
        ]);

        $this->addElement('text', 'base_url', [
            'label'       => $this->translate('Discovery URL'),
            'description' => $this->translate('Must end with /.well-known/openid-configuration'),
            'placeholder' => 'https://example.com/.well-known/openid-configuration',
            'required'    => true,
            'class'       => 'autosubmit',
            'validators'  => [
                new RegexMatchValidator([
                    'pattern'         => '~\Ahttps?://~',
                    'notMatchMessage' => $this->translate('The URL must start with http:// or https://')
                ]),
                // Rejects a URL that Guzzle can't parse, also with "Force Changes", because no login can use it.
                new CallbackValidator(function (string $value, CallbackValidator $validator): bool {
                    try {
                        new Uri($value);
                    } catch (MalformedUriException $e) {
                        $validator->addMessage(sprintf($this->translate('The URL is invalid: %s'), $e->getMessage()));

                        return false;
                    }

                    return true;
                })
            ]
        ]);

        $this->addElement('text', 'client_id', [
            'label'       => $this->translate('Client ID'),
            'description' => $this->translate('Identifies your OAuth application to the provider'),
            'required'    => true
        ]);

        $this->addElement('password', 'client_secret', [
            'label'       => $this->translate('Client Secret'),
            'description' => $this->translate('Authenticates your OAuth application to the provider'),
            'required'    => true
        ]);

        // Many providers require the offline_access scope for refresh tokens
        $this->addElement('text', 'scopes', [
            'label'       => $this->translate('OAuth Scopes'),
            'description' => $this->translate('Space separated, your OAuth application must allow these'),
            'value'       => 'openid profile offline_access groups',
        ]);

        $this->addElement('text', 'redirect_url', [
            'label'       => $this->translate('Redirect URL'),
            'description' => $this->translate(
                'Must point to this Icinga Web instance and match your OAuth application configuration'
            ),
            'value'       => Url::fromPath('sso/oidc/redirection-endpoint')->getAbsoluteUrl(),
            // Autosubmit, so the login URL follows its changes. A new provider has no login URL,
            // and an autosubmit there would clear the typed client secret.
            'class'       => $this->providerId !== null
                ? ['resolve-absolute-url', 'autosubmit']
                : 'resolve-absolute-url',
            'required'    => true
        ]);

        if ($this->providerId !== null) {
            // The field shows a derived value, which a posted value must not replace.
            $this->clearPopulatedValue('login_url');

            $loginUrl = Url::fromPath('sso/oidc/login', ['provider' => $this->providerId]);
            $redirectUrl = $this->getPopulatedValue('redirect_url');
            $parts = is_string($redirectUrl) ? parse_url($redirectUrl) : false;
            $endpointPath = isset($parts['path']) ? rtrim($parts['path'], '/') : '';

            // The login works only on the host of the redirect URL, because the login state lives in the session.
            if (
                isset($parts['scheme'], $parts['host'])
                && str_ends_with($endpointPath, '/sso/oidc/redirection-endpoint')
            ) {
                $path = substr($endpointPath, 0, -strlen('redirection-endpoint')) . 'login';

                // Url::fromPath() treats a URL as internal only if its scheme, host and port match those of the
                // request (SERVER_NAME and SERVER_PORT) and then drops all three. module.js would resolve the
                // remaining relative URL against the host of the browser. The scheme, host and port are set
                // explicitly to get an absolute URL on the host of the redirect URL in any case.
                $loginUrl = Url::fromPath($path, ['provider' => $this->providerId])
                    ->setIsExternal()
                    ->setScheme($parts['scheme'])
                    ->setHost($parts['host'])
                    ->setPort((string) ($parts['port'] ?? ''))
                    ->setBasePath('/')
                    ->setPath(ltrim($path, '/'));
            }

            $this->addElement('text', 'login_url', [
                'label'       => $this->translate('Login URL'),
                'description' => $this->translate(
                    'Starts the login with this provider without the Icinga Web login page,'
                    . ' e.g. from the application portal of your identity provider'
                ),
                'value'       => $loginUrl->getAbsoluteUrl(),
                'class'       => 'resolve-absolute-url',
                'readonly'    => true,
                'ignore'      => true
            ]);
        }

        $this->addElement('text', 'username_claim', [
            'label'       => $this->translate('Username Field'),
            'description' => $this->translate('Claim providing the desired username'),
            'value'       => 'preferred_username',
            'required'    => true
        ]);

        $this->addElement('checkbox', 'map_groups', [
            'label'       => $this->translate('Map Groups'),
            'description' => $this->translate('Apply group memberships from the provider to Icinga Web'),
            'value'       => 'y',
            'class'       => 'autosubmit'
        ]);

        $this->addElement('text', 'groups_claim', [
            'label'       => $this->translate('Groups Field'),
            'description' => $this->translate('Claim providing the desired groups'),
            'value'       => 'groups',
            'required'    => $this->getPopulatedValue('map_groups', 'y') === 'y'
        ]);

        $advanced = new FieldsetElement('advanced_settings');
        $advanced->setLabel($this->translate('Advanced Settings'));
        $this->addElement($advanced);

        $advanced->addElement('text', 'username_search', [
            'label'       => $this->translate('Username Search Regex'),
            'description' => $this->translate('Regular expression to search for in upstream usernames'),
            'placeholder' => '/(.+)/i',
            'validators'  => [new RegexSyntaxValidator()]
        ]);

        $advanced->addElement('text', 'username_replace', [
            'label'       => $this->translate('Username Search Replacement'),
            'description' => $this->translate('What to replace occurrences of the above regex with'),
            'placeholder' => '${1}'
        ]);

        $advanced->addElement('text', 'groupname_search', [
            'label'       => $this->translate('Group Name Search Regex'),
            'description' => $this->translate('Regular expression to search for in upstream group names'),
            'placeholder' => '/(.+)/i',
            'validators'  => [new RegexSyntaxValidator()]
        ]);

        $advanced->addElement('text', 'groupname_replace', [
            'label'       => $this->translate('Group Name Search Replacement'),
            'description' => $this->translate('What to replace occurrences of the above regex with'),
            'placeholder' => '${1}'
        ]);

        $this->addElement('submit', 'btn_submit', [
            'label' => $this->translate('Save')
        ]);

        $this->addElement($this->createCsrfCounterMeasure(Session::getSession()->getId()));
    }

    public function validate(): static
    {
        parent::validate();
        if (! $this->isValid) {
            return $this;
        }

        if ($this->getPopulatedValue('force_creation') === 'y') {
            return $this;
        }

        try {
            Json::decode((new Client())->get($this->getValue('base_url'))->getBody()->getContents());
        } catch (Throwable $e) {
            $this->addMessage(
                $this->translate('Failed to contact the OpenID provider: %s'),
                $e->getMessage()
            );

            $forceCheckbox = $this->createElement(
                'checkbox',
                'force_creation',
                [
                    'ignore'      => true,
                    'label'       => $this->translate('Force Changes'),
                    'description' => $this->translate(
                        'Check this box to enforce changes without connectivity validation'
                    )
                ]
            );

            $this->registerElement($forceCheckbox);
            $this->decorate($forceCheckbox);
            $this->prepend($forceCheckbox);

            $this->isValid = false;
        }

        return $this;
    }

    /**
     * Just like {@link getValues}, but flattens array values (fieldset) into the top-level array
     *
     * @return array
     */
    public function getFlatValues(): array
    {
        $values = [];

        foreach ($this->getValues() as $key => $value) {
            if (is_array($value)) {
                foreach ($value as $subKey => $subValue) {
                    $values[$subKey] = $subValue;
                }
            } else {
                $values[$key] = $value;
            }
        }

        return $values;
    }
}
