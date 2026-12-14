targetScope = 'subscription'

@description('Object ID of the managing Entra tenant. Supply privately at deployment time.')
param managingTenantId string

@description('Object ID of the dedicated P2 Azure-operator security group. Supply privately at deployment time.')
param operatorPrincipalId string

@description('Built-in Monitoring Contributor role definition ID. Supply privately at deployment time.')
param roleDefinitionId string

@description('Existing Azure lab resource group; do not broaden without a new review.')
param resourceGroupName string = 'rg-cross-siem-lab'

@description('Stable public offer name visible in Azure Lighthouse.')
param registrationName string = 'SOC identity lab - Sentinel operations'

var definitionGuid = guid(subscription().id, resourceGroupName, registrationName)

resource registrationDefinition 'Microsoft.ManagedServices/registrationDefinitions@2022-10-01' = {
  name: definitionGuid
  properties: {
    registrationDefinitionName: registrationName
    description: 'Resource-group-only access for the dedicated P2 lab operator group.'
    managedByTenantId: managingTenantId
    authorizations: [
      {
        principalId: operatorPrincipalId
        principalIdDisplayName: 'SOC-LAB-AZURE-OPERATORS-P2'
        roleDefinitionId: roleDefinitionId
      }
    ]
  }
}

module resourceGroupAssignment 'assignment.bicep' = {
  name: 'lighthouse-rg-assignment'
  scope: resourceGroup(resourceGroupName)
  params: {
    registrationDefinitionResourceId: registrationDefinition.id
  }
}

output registrationDefinitionName string = registrationDefinition.name
output delegatedResourceGroup string = resourceGroupName
